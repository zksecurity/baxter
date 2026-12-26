package github

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
)

// With -verbose the log has what each operation was about, also if it was
// refused, but no text the agent wrote.
func TestActionLog(t *testing.T) {
	const slug, secret = "acme/widgets", "the text"
	mgr := newLiveManager(t)
	reader := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsRead, slug})
	for name, tc := range map[string]struct {
		req  func() *http.Request
		want map[string]any
	}{
		"comment": {func() *http.Request {
			return scopedGraphRequest(t, nativeComment, map[string]any{"subjectId": "PR42", "body": secret}, slug+":pr.view:42")
		},
			map[string]any{"operation": "pr.comment", "number": "42"}},
		"create": {func() *http.Request {
			return scopedGraphRequest(t, nativePRCreate, map[string]any{"repositoryId": "R_widgets", "title": secret, "body": secret, "headRefName": "topic\u202e", "baseRefName": "main"}, slug+":pr.list:")
		},
			map[string]any{"operation": "pr.create", "head": `topic\xe2\x80\xae`, "base": "main"}},
		"rerun": {func() *http.Request {
			return scopedRequest(t, http.MethodPost, "/repos/"+slug+"/actions/runs/43/rerun", "")
		},
			map[string]any{"operation": "run.rerun", "number": "43", "jobs": "all"}},
	} {
		for _, level := range []slog.Level{slog.LevelInfo, slog.LevelDebug} {
			var out bytes.Buffer
			svc := NewService(mgr, auditlog.New(&out, 10, auditlog.WithLevel(level)), WithBaseURL(liveAPIBase))
			reply := httptest.NewRecorder()
			svc.serveProxy(reply, tc.req(), reader.identity)
			svc.CloseIdleConnections()
			var got map[string]any
			for line := range strings.Lines(out.String()) {
				var entry map[string]any
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					t.Fatal(err)
				}
				if entry["msg"] == "action" {
					got = entry
				}
			}
			if strings.Contains(out.String(), secret) {
				t.Errorf("%s: the log has the text", name)
			}
			if level == slog.LevelInfo {
				if got != nil {
					t.Errorf("%s: logged without -verbose: %v", name, got)
				}
				continue
			}
			tc.want["target"], tc.want["result"] = slug, "refused"
			for key, value := range tc.want {
				if got[key] != value {
					t.Errorf("%s: %s is %v, want %v in %v", name, key, got[key], value, got)
				}
			}
		}
	}
}
