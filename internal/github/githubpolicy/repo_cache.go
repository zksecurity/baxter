package githubpolicy

import (
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// Save only the validated fields and one bounded entity tag. No entry
// authorizes a request on its own. Every reuse requires a fresh 304 from
// the same GitHub endpoint, including when a repository stays at its ID.
type repoCache struct {
	mu      sync.Mutex
	entries map[string]cachedRepo
}

type cachedRepo struct {
	identity RepoIdentity
	tag      string
}

const maxCachedRepos = 512

// Accept only a single quoted tag. In particular, never reflect "*" or a
// list into If-None-Match, where it could validate an unrelated response.
var entityTag = regexp.MustCompile(`^(W/)?"[!#-~]{0,256}"$`)

func (e cachedRepo) matches(h http.Header) bool {
	if e.tag == "" {
		return false
	}
	tags := h.Values("ETag")
	return len(tags) == 0 || len(tags) == 1 && strings.TrimPrefix(tags[0], "W/") == strings.TrimPrefix(e.tag, "W/")
}

// Consume a validator while it is in flight. A failed check drops it,
// and a concurrent request can still do its own unconditional lookup.
func (c *repoCache) take(slug string) cachedRepo {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[slug]
	delete(c.entries, slug)
	return e
}

func (c *repoCache) keep(slug string, e cachedRepo, h http.Header) {
	if !entityTag.MatchString(e.tag) || len(h.Values("ETag")) > 1 ||
		strings.Contains(strings.ToLower(strings.Join(h.Values("Cache-Control"), ",")), "no-store") ||
		strings.Contains(strings.Join(h.Values("Vary"), ","), "*") {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]cachedRepo)
	}
	if len(c.entries) >= maxCachedRepos {
		for k := range c.entries {
			delete(c.entries, k)
			break
		}
	}
	c.entries[slug] = e
}
