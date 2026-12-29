package gitpolicy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/strictjson"
	"github.com/zksecurity/baxter/internal/tlsutil"
)

// ErrGitLabLookup omits the repository name, origin and response body.
var ErrGitLabLookup = errors.New("GitLab repository visibility lookup failed")

var gitLabTransport = func() http.RoundTripper {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsutil.OutboundClientConfig()
	return transport
}()

// GitLabPublic checks a configured GitLab instance's unauthenticated project
// API. The project may be visible to everyone while its repository is
// restricted to members. The complete namespace must match, even for forks.
func GitLabPublic(ctx context.Context, origin, path string) (bool, error) {
	return gitLabPublic(ctx, origin, path, gitLabTransport)
}

func gitLabPublic(ctx context.Context, origin, path string, transport http.RoundTripper) (bool, error) {
	if cfgval.ValidateHTTPSOrigin("git.gitlab-api-url", origin) != nil || strings.ContainsAny(origin, "?#") || !ValidPath(path) {
		return false, ErrGitLabLookup
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	base := strings.TrimSuffix(origin, "/") + "/api/v4/projects/"
	body, err := gitLabGet(ctx, client, base+url.PathEscape(path))
	if err != nil || body == nil {
		return false, err
	}
	var project struct {
		ID         int64   `json:"id"`
		Path       string  `json:"path_with_namespace"`
		Visibility string  `json:"visibility"`
		Access     *string `json:"repository_access_level"`
	}
	if strictjson.Unmarshal(body, &project) != nil || project.ID <= 0 || !ValidPath(project.Path) || !strings.EqualFold(project.Path, path) {
		return false, ErrGitLabLookup
	}
	if project.Visibility != "public" {
		return false, nil
	}
	if project.Access != nil {
		return *project.Access == "enabled", nil
	}

	// GitLab.com omits the repository access level for anonymous callers.
	// Check anonymous read access by project ID, without sending the SSH
	// credential or relying on a public project page alone.
	branches := base + strconv.FormatInt(project.ID, 10) + "/repository/branches?per_page=1"
	body, err = gitLabGet(ctx, client, branches)
	if err != nil || body == nil {
		return false, err
	}
	var page []struct {
		Name   string `json:"name"`
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if strictjson.Unmarshal(body, &page) != nil || page == nil || len(page) > 1 {
		return false, ErrGitLabLookup
	}
	if len(page) == 1 && (page[0].Name == "" || page[0].Commit.ID == "") {
		return false, ErrGitLabLookup
	}
	// A public empty repository returns an empty page.
	return true, nil
}

// A hidden project or repository returns no data. Service and protocol
// errors stop the operation, including when a policy uses !public_repo.
func gitLabGet(ctx context.Context, client *http.Client, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, ErrGitLabLookup
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "baxter")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrGitLabLookup
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ErrGitLabLookup
	}
	const maxSize = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil || len(body) == 0 || len(body) > maxSize {
		return nil, ErrGitLabLookup
	}
	return body, nil
}
