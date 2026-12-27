package credservice

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

// loggedDecision is an automatic decision as the log tells it, with what a person did afterwards.
type loggedDecision struct {
	ID, Session, Method string
	Input               decider.Input
	Approved            bool
	// Omitted names what the log leaves out of the request. Such a decision cannot be made again.
	Omitted []string
	// Person is "allowed" or "declined" if a person decided on the same access after the refusal,
	// and "revoked" if a person ended the grant. It is a hint, not the right answer.
	Person string
}

// readDecisionLog reads the automatic decisions from a log written with -log-dir.
func readDecisionLog(r io.Reader) ([]*loggedDecision, error) {
	type access struct{ Permission, Target string }
	type line struct {
		Msg, Session, Intent, Request, Grant, Method string
		Text                                         string
		DecisionID                                   string              `json:"decision_id"`
		Asked                                        decider.RequestInfo `json:"decider_request"`
		Known                                        decider.Known
		Approved                                     bool
		Omitted                                      []string
		Pairs                                        []access
	}
	var out []*loggedDecision
	intents := map[string]string{}
	byID, byGrant := map[string]*loggedDecision{}, map[string]*loggedDecision{}
	asked := map[string][]access{} // by request
	byPerson := map[string]bool{}  // grants
	answered := func(session, answer string, pairs []access) {
		for _, d := range out {
			if d.Session == session && !d.Approved && slices.Contains(pairs, access{d.Input.Request.Permission, d.Input.Request.Target}) {
				d.Person = answer
			}
		}
	}
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, 16<<20)
	for lines.Scan() {
		var kind struct{ Msg string }
		if json.Unmarshal(lines.Bytes(), &kind) != nil {
			continue // half a line
		}
		switch kind.Msg {
		case "request_detail", "auto_decision_detail", "grant_auto_approved", "grant_approved", "grant_detail", "request_declined", "grant_revoked":
		default:
			continue
		}
		var l line
		if err := json.Unmarshal(lines.Bytes(), &l); err != nil {
			return nil, err
		}
		switch l.Msg {
		case "request_detail":
			asked[l.Request] = l.Pairs
			if l.Intent != "" {
				intents[l.Intent] = l.Text
			}
		case "auto_decision_detail":
			d := &loggedDecision{ID: l.DecisionID, Session: l.Session, Method: l.Method, Approved: l.Approved, Omitted: l.Omitted,
				Input: decider.Input{Intent: intents[l.Intent], Request: l.Asked, Known: l.Known}}
			out, byID[d.ID] = append(out, d), d
		case "grant_auto_approved":
			if d := byID[l.DecisionID]; d != nil {
				byGrant[l.Grant] = d
			}
		case "grant_approved":
			byPerson[l.Grant] = true
		case "grant_detail":
			if byPerson[l.Grant] {
				answered(l.Session, "allowed", l.Pairs)
			}
		case "request_declined":
			answered(l.Session, "declined", asked[l.Request])
		case "grant_revoked":
			if d := byGrant[l.Grant]; d != nil {
				d.Person = "revoked"
			}
		}
	}
	return out, lines.Err()
}

// The log has all that it takes to make a decision again, and tells what a person thought of it.
func TestDecisionsFromLog(t *testing.T) {
	const text = "Work on acme/app: \"fix\" it\\\nand read æ only"
	path := t.TempDir()
	dir, err := auditlog.OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	approve := true
	srv, state := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) {
		if approve {
			return http.StatusOK, openAIApproveAtJSON("gpt-6-luna", 0.95)
		}
		return http.StatusOK, openAIDenyAtJSON("gpt-6-luna", 0.95)
	})
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	m, err := newTestManager(t, cfg, auditlog.New(io.Discard, 0, auditlog.WithDir(dir), auditlog.WithLevel(slog.LevelDebug)),
		WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	id := newTestIdentity(t, m)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")

	var sent [][]byte
	ask := func(yes bool, target string) *AuthorizationResult {
		approve = yes
		got, err := authorizeTool(t, m, id, "github:contents:read", target)
		if (err == nil) != yes {
			t.Fatalf("%s: %v", target, err)
		}
		state.mu.Lock()
		defer state.mu.Unlock()
		sent = append(sent, state.lastBody)
		return got
	}
	manual := func(target string) string {
		res, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "github:contents:read", Target: target}}})
		if err != nil {
			t.Fatal(err)
		}
		return res.RequestID
	}
	first := ask(true, "acme/app")
	ask(false, "acme/wanted")
	ask(false, "acme/unwanted")
	ask(false, "acme/ignored")
	snap, err := m.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeGrant(t.Context(), snap.Sessions[0].ID, first.GrantID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	wanted := manual("acme/wanted")
	if _, err := m.ApproveRequest(approveCtxWithTerms(t.Context(), m, wanted), wanted, "alice", nil); err != nil {
		t.Fatal(err)
	}
	declined := manual("acme/unwanted")
	if err := m.DeclineRequest(requestNonceCtx(t.Context(), m, declined), declined, "alice", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	files, _ := filepath.Glob(filepath.Join(path, "baxter-*"))
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := readDecisionLog(f)
	if err != nil || len(got) != 4 {
		t.Fatalf("%d decisions, %v", len(got), err)
	}
	again := decider.New(*cfg.Decider, srv.Client())
	for i, person := range []string{"revoked", "allowed", "declined", ""} {
		d := got[i]
		if d.Person != person || d.Approved != (i == 0) || d.Input.Intent != text || d.ID == "" {
			t.Errorf("decision %d: %+v", i, d)
		}
		if _, err := again.Decide(t.Context(), d.Input, decider.Options{}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(state.lastBody, sent[i]) {
			t.Errorf("decision %d asks the model something else than before:\n%s\n%s", i, state.lastBody, sent[i])
		}
	}
}
