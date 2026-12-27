//go:build e2e

package e2e_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// Run native gh through bx, including commands for which Baxter has no
// specialized planner. The CLI drives HTTP against an isolated fixture.
// A refusal must stop the request before the credential-bearing transport.
func TestNativeGitHubAPICommands(t *testing.T) {
	gh := nativeGHBinary(t)
	root := t.TempDir()
	bx := buildRunGW(t, root)
	if err := os.Symlink(gh, filepath.Join(root, "gh")); err != nil {
		t.Fatal(err)
	}
	type command struct {
		args, method, path string
		status             int
		reply, want        string
	}
	const repo = "/repos/acme/widgets"
	const flags = " -R acme/widgets"
	cmds := []command{
		{"search repos relay --json fullName", "GET", "/search/repositories", 200, `{"total_count":1,"items":[{"full_name":"acme/widgets"}]}`, "acme/widgets"},
		{"search code relay --json path", "GET", "/search/code", 200, `{"total_count":1,"items":[{"path":"relay.go"}]}`, "relay.go"},
		{"search commits relay --json sha", "GET", "/search/commits", 200, `{"total_count":1,"items":[{"sha":"abc123"}]}`, "abc123"},
		{"gpg-key list", "GET", "/user/gpg_keys", 200, `[{"id":7,"key_id":"ABCDEF1234","emails":[{"email":"account@example.org"}]}]`, "ABCDEF1234"},
		{"gist view d8d7e6", "GET", "/gists/d8d7e6", 200, `{"id":"d8d7e6","files":{"relay.txt":{"filename":"relay.txt","content":"fixture gist","truncated":false}}}`, "fixture gist"},
		{"repo deploy-key list" + flags, "GET", repo + "/keys", 200, `[{"id":13,"title":"fixture-key","key":"ssh-ed25519 fixture","read_only":true,"created_at":"2026-01-01T00:00:00Z"}]`, "fixture-key"},
		{"cache list --json key" + flags, "GET", repo + "/actions/caches", 200, `{"total_count":1,"actions_caches":[{"key":"fixture-cache","id":4}]}`, "fixture-cache"},
		{"variable list --json name" + flags, "GET", repo + "/actions/variables", 200, `{"total_count":1,"variables":[{"name":"COLOR","value":"red"}]}`, "COLOR"},
		{"secret list --json name" + flags, "GET", repo + "/actions/secrets", 200, `{"total_count":1,"secrets":[{"name":"FIXTURE_KEY"}]}`, "FIXTURE_KEY"},
		{"label create test --color 123456" + flags, "POST", repo + "/labels", 201, `{"name":"test","color":"123456"}`, ""},
		{"label delete test --yes" + flags, "DELETE", repo + "/labels/test", 204, "", ""},
		{"variable set COLOR -b red" + flags, "POST", repo + "/actions/variables", 201, `{"name":"COLOR","value":"red"}`, ""},
		{"variable delete COLOR" + flags, "DELETE", repo + "/actions/variables/COLOR", 204, "", ""},
		{"cache delete 4" + flags, "DELETE", repo + "/actions/caches/4", 204, "", ""},
	}
	if !isGH246(t) {
		cmds = append(cmds,
			command{"repo license list", "GET", "/licenses", 200, `[{"key":"mit","name":"MIT License","spdx_id":"MIT"}]`, "MIT"},
			command{"repo gitignore list", "GET", "/gitignore/templates", 200, `["Golang","Rust"]`, "Golang"},
			command{"repo autolink list" + flags, "GET", repo + "/autolinks", 200, `[{"id":3,"key_prefix":"ABC-","url_template":"https://example.org/<num>","is_alphanumeric":false}]`, "ABC-"},
			command{"variable get COLOR" + flags, "GET", repo + "/actions/variables/COLOR", 200, `{"name":"COLOR","value":"red"}`, "red"},
			command{"repo read-file README.md" + flags, "GET", repo + "/contents/README.md", 200, `{"type":"file","name":"README.md","encoding":"base64","content":"Rml4dHVyZSByZWFkbWU="}`, "Fixture readme"})
	}
	var program strings.Builder
	endpoints := map[string]command{}
	for _, c := range cmds {
		fmt.Fprintf(&program, "allow() :- request(\"gh.api\", %q, %q).\n", c.method, "api.github.com"+c.path)
		endpoints[c.method+" "+c.path] = c
	}
	for _, allowed := range []bool{false, true} {
		name, policy := "refused", "deny()."
		if allowed {
			name, policy = "allowed", program.String()
		}
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var sent []string
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+proxyFixtureToken {
					t.Error("wrong GitHub credential")
				}
				route := r.Method + " " + r.URL.Path
				mu.Lock()
				sent = append(sent, route)
				mu.Unlock()
				c, ok := endpoints[route]
				if !ok || !allowed {
					t.Errorf("unexpected upstream %s", route)
					http.Error(w, "unexpected", 400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(c.status)
				io.WriteString(w, c.reply)
			}))
			t.Cleanup(api.Close)
			var observed atomic.Int32
			f := newConfiguredProxyGateway(t, api, proxyOptions{policy: policy, observe: func(*http.Request) { observed.Add(1) }})
			work := t.TempDir()
			env := append(runTestEnv(t.TempDir(), f.gateway), "PATH="+root+":/usr/bin:/bin", "HTTPS_PROXY=http://127.0.0.1:1", "GH_NO_UPDATE_NOTIFIER=1")
			if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), bx, "init"); got.code != 0 {
				t.Fatal(got.err)
			}
			for _, tc := range cmds {
				t.Run(tc.args, func(t *testing.T) {
					start := observed.Load()
					got := runCommand(t, work, env, bx, append([]string{"gh"}, strings.Fields(tc.args)...)...)
					if observed.Load() == start {
						t.Error("command did not reach Baxter")
					}
					if strings.Contains(got.out+got.err, proxyFixtureToken) {
						t.Fatal("credential in command output")
					}
					mu.Lock()
					defer mu.Unlock()
					calls := sent
					sent = nil
					if allowed {
						if got.code != 0 || !strings.Contains(got.out+got.err, tc.want) || len(calls) != 1 || calls[0] != tc.method+" "+tc.path {
							t.Errorf("expected %s %s and %q, got %v: %+v", tc.method, tc.path, tc.want, calls, got)
						}
					} else if got.code == 0 || len(calls) != 0 {
						t.Errorf("expected refusal before any upstream call, got %v: %+v", calls, got)
					}
				})
			}
		})
	}
}
