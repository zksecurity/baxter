package credservice

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/bearer"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/shadow"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

// shadowLog waits for n lines and returns them.
func shadowLog(t *testing.T, dir string, n int) []shadow.Entry {
	t.Helper()
	var all []shadow.Entry
	for range 200 {
		all = nil
		f, err := os.Open(filepath.Join(dir, "shadow.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewScanner(f)
		for lines.Scan() {
			var e shadow.Entry
			if err := json.Unmarshal(lines.Bytes(), &e); err == nil {
				all = append(all, e)
			}
		}
		_ = f.Close()
		if len(all) >= n {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(all) != n {
		t.Fatalf("%d decisions, want %d: %+v", len(all), n, all)
	}
	return all
}

// Baxter decides the same with and without shadow mode, whatever the policies say.
func TestShadowModeChangesNoDecision(t *testing.T) {
	var dir string
	decide := func(mode config.AutoMode, policy string) (answers []string) {
		cfg := enrolled.Config(t, concConfig(t), time.Now())
		client := cfg.Clients[enrolled.Client]
		client.Policy = policy
		cfg.Clients[enrolled.Client] = client
		cfg.Permissions.Auto = config.AutoConfig{Mode: mode}
		dir = cfg.ShadowLogDir()
		m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		req, id := enrollTestPeer(t, m)
		for _, pair := range [][2]string{
			{"github:contents:read", concAutoRepo},           // standing access
			{"github:contents:read", "someone/else"},         // nothing allows it
			{"github:contents:write", concAutoRepo + "@dev"}, // standing access
		} {
			_, err := authorizeTool(t, m, id, pair[0], pair[1])
			answers = append(answers, map[bool]string{true: "yes", false: "no"}[err == nil])
		}
		body := `{"audience":"token/` + concSecret + `@` + concSecretDest + `"}`
		r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeBearers, strings.NewReader(body))
		r.TLS = req.TLS
		r.Header.Set(ConversationHeader, "t3code:thread-1")
		out := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(out, r)
		answers = append(answers, out.Result().Status)
		if mode == config.AutoShadow {
			shadowLog(t, dir, 4)
		}
		return answers
	}
	want := decide(config.AutoOff, "deny().")
	if _, err := os.Stat(dir); err == nil {
		t.Error("there is a shadow log although shadow mode is off")
	}
	got := decide(config.AutoShadow, `deny() :- request("read"). allow() :- request("secret.use").`)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("with shadow mode %v, without %v", got, want)
	}
	all := shadowLog(t, dir, 4)
	for i, want := range []struct {
		op, answer, by string
		allowed        bool
	}{
		{"read " + concAutoRepo, shadow.Refuse, "standing access", true},
		{"read someone/else", shadow.Refuse, "", false},
		{"git.push " + concAutoRepo + " dev", shadow.Ask, "standing access", true},
		{"secret.use " + concSecret + " " + concSecretDest, shadow.Allow, "", false},
	} {
		e := all[i]
		if strings.Join(e.Operation, " ") != want.op || e.Answer != want.answer || e.By != want.by || e.Allowed != want.allowed {
			t.Errorf("decision %d: %v %s by %q allowed=%v, want %+v", i, e.Operation, e.Answer, e.By, e.Allowed, want)
		}
	}
	if all[3].Conversation != "t3code:thread-1" || all[0].Conversation != "" {
		t.Errorf("conversations %q and %q", all[0].Conversation, all[3].Conversation)
	}
}

// A request that Baxter forwards is seen with its method and path.
func TestShadowModeSeesForwardedRequests(t *testing.T) {
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	cfg.Permissions.Auto = config.AutoConfig{Mode: config.AutoShadow}
	dir := cfg.ShadowLogDir()
	m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	req, id := enrollTestPeer(t, m)
	call := func(route, body string, out any) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, enrolled.Origin+route, strings.NewReader(body))
		r.TLS = req.TLS
		rec := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(rec, r)
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil || rec.Code >= 300 {
			t.Fatalf("%s: %d %s", route, rec.Code, rec.Body)
		}
	}
	var asked submission
	call(routeRequests, `{"pairs":[{"permission":"token:use","target":"`+concSecret+`@`+concSecretDest+`"}]}`, &asked)
	if asked.Status == RequestPending {
		approveRequest(t, m, asked.RequestID)
	}
	var issued bearerOutput
	call(routeBearers, `{"audience":"token/`+concSecret+`@`+concSecretDest+`"}`, &issued)
	r := httptest.NewRequest(http.MethodGet, enrolled.Origin, nil)
	r.TLS = req.TLS
	ctx := forwardingContext(bearer.RequestContext(r), id)
	auth, err := m.AuthorizeToken(ctx, issued.Token, concSecretDest, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth.Observe("DELETE", "/v1/items/7")
	e := shadowLog(t, dir, 1)[0]
	if got := strings.Join(e.Operation, " "); got != "secret.use "+concSecret+" "+concSecretDest+" DELETE /v1/items/7" || !e.Allowed || e.By == "" {
		t.Errorf("%s allowed=%v by %q", got, e.Allowed, e.By)
	}
	// Baxter starts again with the log in place, and goes on with it.
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := authorizeTool(t, m, admitTestPeer(t, m, req), "github:contents:read", concAutoRepo); err != nil {
		t.Fatal(err)
	}
	shadowLog(t, dir, 2)
}
