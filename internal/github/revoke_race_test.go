package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/testfixture/policytest"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

const (
	liveApprover    = "alice"
	liveGitHubToken = "ghp_live_test_token"
	// liveAPIBase is never dialled: requests go to an in-process transport.
	liveAPIBase  = "https://api.example.com"
	liveBlobBase = "https://blob.example.com"
)

// newLiveManager returns a real, unlocked credential service so grant and
// session revocation go through the production Done-channel plumbing rather
// than a stub.
func newLiveManager(t *testing.T, opts ...credservice.ManagerOption) *credservice.Manager {
	t.Helper()
	cfg := &config.Config{
		Instance: "gw1",
		Owner:    liveApprover, Clients: map[string]config.ClientConfig{enrolled.Client: {Policy: `approval() :- request(_).`}},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		GitHub:   githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		LoadedAt: time.Now().UTC(),
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(&bytes.Buffer{}, 50), append([]credservice.ManagerOption{credservice.WithGitHubRepoResolver(githubrepo.Resolve)}, opts...)...)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr
}

// liveGrant owns a reviewed policy. Decisions under it are allocated at use.
type liveGrant struct {
	mgr                 *credservice.Manager
	identity            credservice.Identity
	sessionID, policyID string
}

func livePolicy(t *testing.T, pairs ...[2]string) string {
	t.Helper()
	var rules []string
	for _, p := range pairs {
		repo, ref, _ := strings.Cut(p[1], "@")
		repo = strings.ToLower(repo)
		var ops []string
		switch p[0] {
		case "github:issues:read", "github:pull-requests:read", "github:actions:read", "github:contents:read":
			pattern := map[string]string{"github:issues:read": "issue", "github:pull-requests:read": "pr", "github:actions:read": "(run|workflow)", "github:contents:read": "(repo|release)"}[p[0]]
			rules = append(rules, fmt.Sprintf(`allow() :- request("gh.read",%q), operation(Op), matches(Op,"gh[.]%s[.].+").`, repo, pattern))
		case "github:issues:write":
			ops = []string{"gh.issue.create", "gh.issue.comment", "gh.issue.state", "gh.issue.edit"}
		case "github:pull-requests:write":
			ops = []string{"gh.pr.create", "gh.pr.comment", "gh.pr.edit", "gh.pr.state", "gh.pr.merge", "gh.pr.approve", "gh.pr.review", "gh.pr.request_changes"}
		case "github:actions:write":
			ops = []string{"gh.run.rerun"}
		case "github:projects:list":
			ops = []string{"gh.project.list"}
		case "github:projects:resolve":
			rules = append(rules, `allow() :- request("gh.project.resolve").`)
		case "github:projects:read":
			ops = []string{"gh.project.read"}
		case "github:projects:write":
			ops = []string{"gh.project.write"}
		case "github:contents:write":
			if ref == "*" {
				rules = append(rules, fmt.Sprintf(`allow() :- request("git.push",%q).`, "github.com/"+repo))
			} else {
				refText, _ := json.Marshal(ref)
				rules = append(rules, fmt.Sprintf(`allow() :- request("git.push",%q,%s).`, "github.com/"+repo, refText))
			}
		default:
			t.Fatalf("unmapped test access %v", p)
		}
		for _, op := range ops {
			rule := fmt.Sprintf(`allow() :- request(%q,%q).`, op, repo)
			if !slices.Contains(rules, rule) {
				rules = append(rules, rule)
			}
		}
	}
	return strings.Join(rules, "\n")
}

func grantLive(t *testing.T, mgr *credservice.Manager, identity credservice.Identity, pairs ...[2]string) liveGrant {
	t.Helper()
	if identity.ID() == "" {
		identity = enrollGitHub(t, mgr)
	}
	review := policytest.Approve(t, mgr, identity, livePolicy(t, pairs...))
	return liveGrant{mgr: mgr, identity: identity, sessionID: review.SessionID, policyID: review.IntentID}
}

// decisionID returns the decision for a single-operation policy after use.
func (g liveGrant) decisionID(t *testing.T) string {
	t.Helper()
	caps, err := g.mgr.Capabilities(t.Context(), g.identity)
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range caps.LiveGrants {
		if grant.AutoIntentID == g.policyID {
			return grant.ID
		}
	}
	t.Fatal("no decision under approved policy")
	return ""
}

func enrollGitHub(t *testing.T, mgr *credservice.Manager) credservice.Identity {
	t.Helper()
	time.Sleep(time.Nanosecond)
	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func (g liveGrant) revokeGrant() error {
	return g.mgr.RevokeIntent(context.Background(), g.sessionID, g.policyID, liveApprover, nil)
}

func (g liveGrant) revokeSession() error {
	return g.mgr.RevokeSession(context.Background(), g.sessionID, liveApprover, nil)
}

// revokeKinds covers both ways an owner can end a grant: revoking the grant
// itself (its own context) and revoking the session (the parent context).
var revokeKinds = []struct {
	name   string
	revoke func(liveGrant) error
}{
	{"grant", liveGrant.revokeGrant},
	{"session", liveGrant.revokeSession},
}

func liveCtx() context.Context {
	return context.Background()
}

// roundTripFunc serves GitHub API requests in-process.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(r *http.Request, status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{
		StatusCode:    status,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(b)),
		ContentLength: int64(len(b)),
		Request:       r,
	}
}

// fakeGitHubReply returns a canned GitHub API answer for the read endpoints
// used by the revoke tests.
func fakeGitHubReply(r *http.Request) *http.Response {
	switch {
	case r.URL.Host == strings.TrimPrefix(liveBlobBase, "https://"):
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader("--- FAIL: TestWidget\n")),
			Request:    r,
		}
	case strings.HasSuffix(r.URL.Path, "/jobs/100/logs"):
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {liveBlobBase + "/logs.txt"}},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    r,
		}
	case strings.HasSuffix(r.URL.Path, "/jobs/200/logs"):
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader("--- FAIL: TestWidget\n")),
			Request:    r,
		}
	case strings.HasSuffix(r.URL.Path, "/actions/runs/55"):
		repoRef := map[string]any{"id": 1001, "full_name": "acme/widgets"}
		return jsonResponse(r, http.StatusOK, map[string]any{
			"id": 55, "event": "pull_request", "head_branch": "main",
			"head_sha":        "0123456789012345678901234567890123456789",
			"head_repository": repoRef, "repository": repoRef,
		})
	case r.URL.Path == "/graphql":
		return jsonResponse(r, http.StatusOK, graphViewResponse(testGraphRequest(r), githubrepo.ID("acme/widgets")))
	case strings.HasSuffix(r.URL.Path, "/comments"):
		return jsonResponse(r, http.StatusOK, []map[string]any{{"id": 1, "body": "secret comment"}})
	case strings.HasSuffix(r.URL.Path, "/actions/runs"):
		return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflow_runs": []map[string]any{{"id": 9}}})
	case strings.Contains(r.URL.Path, "/pulls/"):
		return jsonResponse(r, http.StatusOK, map[string]any{"number": 42, "title": "secret pr"})
	default:
		return jsonResponse(r, http.StatusOK, map[string]any{"number": 7, "title": "secret issue"})
	}
}

// notFoundReply is an upstream error whose message must not reach the agent
// once the grant has ended.
func notFoundReply(r *http.Request) *http.Response {
	return jsonResponse(r, http.StatusNotFound, map[string]any{"message": "secret upstream message"})
}

// Regression test: a revoke that completes after Baxter's pre-send grant
// check but before the upstream response is read must not let the response
// through, neither its data nor its status or error message. The in-process
// transport revokes synchronously and then answers at once, so the context
// cancellation never gets a chance to abort the request; only a
// post-response grant check can catch it.
func TestConcurrencyRevokeBeforeResponseDeniesResult(t *testing.T) {
	cases := []struct {
		name     string
		revokeOn func(*http.Request) bool
		reply    func(*http.Request) *http.Response // nil: fakeGitHubReply
		call     func(*Service, credservice.Identity) (any, error)
	}{
		{
			name:     "issue_view",
			revokeOn: func(r *http.Request) bool { return r.URL.Path == "/graphql" },
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.IssueView(liveCtx(), IssueViewInput{Identity: key, Repo: "acme/widgets", Number: 7})
			},
		},
		{
			name: "pr_view comments (second GraphQL page)",
			revokeOn: func(r *http.Request) bool {
				return r.URL.Path == "/graphql" && testGraphRequest(r).Variables.Cursor != ""
			},
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.PRView(liveCtx(), IssueViewInput{Identity: key, Repo: "acme/widgets", Number: 42, IncludeComments: true})
			},
		},
		{
			name:     "ci_runs",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/actions/runs") },
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.CIRuns(liveCtx(), CIRunsInput{Identity: key, Repo: "acme/widgets"})
			},
		},
		{
			name:     "ci_log redirect download",
			revokeOn: func(r *http.Request) bool { return r.URL.Path == "/logs.txt" },
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.CILog(liveCtx(), CILogInput{Identity: key, Repo: "acme/widgets", JobID: 100})
			},
		},
		{
			name:     "ci_log direct body",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/jobs/200/logs") },
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.CILog(liveCtx(), CILogInput{Identity: key, Repo: "acme/widgets", JobID: 200})
			},
		},
		{
			name:     "issue_view 404",
			revokeOn: func(r *http.Request) bool { return r.URL.Path == "/graphql" },
			reply:    notFoundReply,
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.IssueView(liveCtx(), IssueViewInput{Identity: key, Repo: "acme/widgets", Number: 7})
			},
		},
		{
			name:     "ci_log direct 404",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/jobs/200/logs") },
			reply:    notFoundReply,
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.CILog(liveCtx(), CILogInput{Identity: key, Repo: "acme/widgets", JobID: 200})
			},
		},
		{
			name:     "ci_log redirect 404",
			revokeOn: func(r *http.Request) bool { return r.URL.Path == "/logs.txt" },
			reply:    notFoundReply,
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.CILog(liveCtx(), CILogInput{Identity: key, Repo: "acme/widgets", JobID: 100})
			},
		},
		{
			name:     "ci_rerun 404",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/actions/runs/55/rerun") },
			reply:    notFoundReply,
			call: func(s *Service, key credservice.Identity) (any, error) {
				return s.CIRerun(liveCtx(), CIRerunInput{Identity: key, Repo: "acme/widgets", RunID: 55})
			},
		},
	}
	for _, tc := range cases {
		for _, rk := range revokeKinds {
			t.Run(tc.name+"/"+rk.name, func(t *testing.T) {
				mgr := newLiveManager(t)
				g := grantLive(t, mgr, credservice.Identity{},
					[2]string{"github:issues:read", "acme/widgets"},
					[2]string{"github:pull-requests:read", "acme/widgets"},
					[2]string{"github:actions:read", "acme/widgets"}, [2]string{"github:actions:write", "acme/widgets"},
				)
				var revoked, after atomic.Bool
				rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if revoked.Load() {
						after.Store(true)
					}
					if tc.revokeOn(r) && !revoked.Swap(true) {
						if err := rk.revoke(g); err != nil {
							t.Errorf("revoke: %v", err)
						}
						if tc.reply != nil {
							return tc.reply(r), nil
						}
					}
					return fakeGitHubReply(r), nil
				})
				svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50),
					WithBaseURL(liveAPIBase),
					WithHTTPClient(&http.Client{Transport: rt}),
				)
				res, err := tc.call(svc, g.identity)
				if !revoked.Load() {
					t.Fatalf("revoke hook never fired (err=%v)", err)
				}
				if !errors.Is(err, credservice.ErrAccessDenied) {
					t.Fatalf("err = %v (result %+v), want ErrAccessDenied for a response read after revoke returned", err, res)
				}
				if after.Load() {
					t.Fatalf("a request was sent after the revoke")
				}
			})
		}
	}
}

// A revoke that lands while the first upstream call of a multi-call tool is
// being served stops the tool there: the fake GitHub signals once call 1
// arrived, the test revokes, then the fake answers normally. The tool must
// report access denied and never issue call 2.
func TestConcurrencyRevokeDuringFirstCallStopsTool(t *testing.T) {
	cases := []struct {
		name  string
		first string // "METHOD /path" of call 1
		call  func(*Service, credservice.Identity) error
	}{
		{
			name:  "issue_view comments",
			first: "POST /graphql",
			call: func(s *Service, key credservice.Identity) error {
				_, err := s.IssueView(liveCtx(), IssueViewInput{Identity: key, Repo: "acme/widgets", Number: 7, IncludeComments: true})
				return err
			},
		},
		{
			name:  "issue_comment",
			first: "GET " + concRepoPath + "/issues/7",
			call: func(s *Service, key credservice.Identity) error {
				_, err := s.IssueComment(liveCtx(), IssueCommentInput{Identity: key, Repo: "acme/widgets", Number: 7, Body: "hi"})
				return err
			},
		},
		{
			name:  "issue_set_state",
			first: "GET " + concRepoPath + "/issues/7",
			call: func(s *Service, key credservice.Identity) error {
				_, err := s.IssueSetState(liveCtx(), IssueSetStateInput{Identity: key, Repo: "acme/widgets", Number: 7, State: "closed"})
				return err
			},
		},
	}
	for _, tc := range cases {
		for _, rk := range revokeKinds {
			t.Run(tc.name+"/"+rk.name, func(t *testing.T) {
				mgr := newLiveManager(t)
				g := grantLive(t, mgr, credservice.Identity{},
					[2]string{"github:issues:read", "acme/widgets"}, [2]string{"github:issues:write", "acme/widgets"},
				)
				var (
					calls    atomic.Int32
					arrived  = make(chan struct{})
					released = make(chan struct{})
				)
				release := sync.OnceFunc(func() { close(released) })
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					n := calls.Add(1)
					got := r.Method + " " + r.URL.Path
					if n > 1 {
						t.Errorf("upstream call %d (%s) made after revoke", n, got)
					} else if got != tc.first {
						t.Errorf("first call = %q, want %q", got, tc.first)
					}
					if n == 1 {
						close(arrived)
						<-released
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "title": "t", "state": "open"})
				}))
				defer srv.Close()
				// Runs before srv.Close even on t.Fatal, so the held handler
				// never blocks the shutdown.
				defer release()
				svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))

				errc := make(chan error, 1)
				go func() { errc <- tc.call(svc, g.identity) }()
				select {
				case <-arrived:
				case err := <-errc:
					t.Fatalf("tool returned before its first upstream call: %v", err)
				}
				if err := rk.revoke(g); err != nil {
					t.Fatalf("revoke: %v", err)
				}
				release()
				if err := <-errc; !errors.Is(err, credservice.ErrAccessDenied) {
					t.Fatalf("err = %v, want ErrAccessDenied", err)
				}
				if n := calls.Load(); n != 1 {
					t.Fatalf("upstream calls = %d, want 1", n)
				}
			})
		}
	}
}

// readPairs returns the four GitHub read pairs on repo.
func readPairs(repo string) [][2]string {
	return [][2]string{
		{"github:contents:read", repo},
		{"github:pull-requests:read", repo},
		{"github:issues:read", repo},
		{"github:actions:read", repo},
	}
}
