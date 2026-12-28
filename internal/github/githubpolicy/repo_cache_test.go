package githubpolicy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/secret"
)

func TestRepoVisibilityRevalidation(t *testing.T) {
	const base = `{"id":42,"full_name":"Acme/Widgets","default_branch":"main"`
	const public = base + `,"visibility":"public","private":false}`
	const private = base + `,"visibility":"private","private":true}`
	steps := []struct {
		name, ifNoneMatch   string
		status              int
		tag, body           string
		wantPublic, wantErr bool
	}{
		{"cold", "", 200, `W/"a"`, public, true, false},
		{"unchanged", `W/"a"`, 304, `W/"a"`, "", true, false},
		{"now private", `W/"a"`, 200, `"b"`, private, false, false},
		{"still private", `"b"`, 304, "", "", false, false},
		{"public again", `"b"`, 200, `"c"`, public, true, false},
		{"error cannot reuse public", `"c"`, 503, "", "", false, true},
		{"orphan 304", "", 304, `"c"`, "", false, true},
		{"no validator", "", 200, "", public, true, false},
		{"internal", "", 200, "", base + `,"visibility":"internal","private":false}`, false, false},
		{"missing visibility", "", 200, "", base + `,"private":false}`, false, false},
		{"missing private", "", 200, "", base + `,"visibility":"public"}`, false, false},
		{"conflict", "", 200, "", base + `,"visibility":"public","private":true}`, false, false},
		{"invalid tag", "", 200, "*", public, true, false},
		{"fresh tag", "", 200, `"d"`, public, true, false},
		{"different validator", `"d"`, 304, `"e"`, "", false, true},
		{"moved", "", 301, "", "", false, true},
		{"wrong repository", "", 200, "", `{"id":42,"full_name":"acme/other","visibility":"public","private":false}`, false, true},
	}
	var n atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1)) - 1
		if i >= len(steps) {
			t.Error("unexpected lookup")
			w.WriteHeader(500)
			return
		}
		s := steps[i]
		if r.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("%s may use stale metadata", s.name)
		}
		if got := r.Header.Get("If-None-Match"); got != s.ifNoneMatch {
			t.Errorf("%s validator = %q, want %q", s.name, got, s.ifNoneMatch)
		}
		if s.tag != "" {
			w.Header().Set("ETag", s.tag)
		}
		w.WriteHeader(s.status)
		if s.body != "" {
			fmt.Fprint(w, s.body)
		}
	}))
	defer server.Close()
	resolve := NewRepoIdentityResolverTransport(GitHubConfig{Token: secret.New("fixture"), APIBaseURL: server.URL}, server.Client().Transport, nil)
	for i, s := range steps {
		slug := "acme/widgets"
		if i%2 == 1 {
			slug = "Acme/Widgets"
		}
		got, err := resolve(t.Context(), slug)
		if (err != nil) != s.wantErr || got.Public != s.wantPublic || err == nil && (got.ID != 42 || got.DefaultBranch != "main") {
			t.Errorf("%s: %+v, %v", s.name, got, err)
		}
	}
	if n.Load() != int32(len(steps)) {
		t.Fatalf("expected a fresh lookup for each request, got %d", n.Load())
	}
}

func TestRepoCacheScope(t *testing.T) {
	c := new(repoCache)
	e := cachedRepo{RepoIdentity{ID: 1, Public: true}, `"example"`}
	ambiguous := http.Header{"Etag": {e.tag, `"other"`}}
	if e.matches(ambiguous) {
		t.Error("accepted a 304 with conflicting validators")
	}
	for _, h := range []http.Header{
		{"Cache-Control": {"private, no-store"}},
		{"Vary": {"Accept", "*"}},
		ambiguous,
	} {
		c.keep("no/store", e, h)
		if c.take("no/store").tag != "" {
			t.Errorf("cached despite %v", h)
		}
	}
	c.keep("a/b", e, nil)
	if c.take("other/b").tag != "" || c.take("a/b") != e {
		t.Error("cache did not isolate repository names")
	}
	for i := range maxCachedRepos + 1 {
		c.keep(fmt.Sprint(i), e, nil)
	}
	if len(c.entries) > maxCachedRepos {
		t.Error("unbounded cache")
	}
}
