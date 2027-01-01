package credservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/testfixture/t3mcp"
)

func TestBoundT3Policy(t *testing.T) {
	var crossed, offline, partial, forwarded, agentOnly, unknown atomic.Bool
	var modelCalls, reads atomic.Int64
	at := time.Now().UTC().Add(-1 * time.Minute)
	endpoint := t3mcp.New(t, func(a t3mcp.Arguments) any {
		reads.Add(1)
		if offline.Load() {
			return nil
		}
		id := a.ThreadID
		if crossed.Load() {
			id = "beta"
		}
		var msg string
		switch id {
		case "alpha":
			msg = firstMessage
		case "beta":
			msg = followUp
		default:
			t.Error("unrecognized thread")
			return nil
		}
		source := "web"
		if forwarded.Load() {
			source = "mcp"
		}
		if unknown.Load() {
			source = "future-private-source"
		}
		item := map[string]any{"itemId": "u", "position": 3, "type": "user_message", "createdBy": "user", "creationSource": source, "text": msg, "updatedAt": at}
		if id == "beta" {
			item["sourceThreadId"] = id
		}
		if agentOnly.Load() {
			item["createdBy"] = "agent"
			item["creationSource"] = "provider"
			item["type"] = "assistant_message"
		}
		return map[string]any{"thread": map[string]any{"threadId": id, "updatedAt": at}, "items": []any{item}, "hasMore": partial.Load()}
	})
	chat := &config.T3Config{Endpoint: endpoint, Client: enrolled.Client, Token: secret.New(t3mcp.Token)}
	judge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelCalls.Add(1)
		var body struct {
			Input []struct{ Content []struct{ Text string } }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Input) != 2 {
			t.Error("bad policy request")
			return
		}
		var texts []string
		for _, c := range body.Input[1].Content {
			texts = append(texts, c.Text)
		}
		text := strings.Join(texts, "\n")
		a, b := strings.Contains(text, firstMessage), strings.Contains(text, followUp)
		if a == b || strings.Contains(text, t3mcp.Token) {
			t.Error("mixed or missing user instructions")
			return
		}
		policy := firstPolicy
		if b {
			policy = nextPolicy
		}
		io.WriteString(w, policyResponse("", policy))
	}))
	defer judge.Close()
	cfg := intentTestConfig(t, judge.URL+"/v1/responses")
	cfg.PolicyAgent.T3 = chat
	cfg.PolicyAgent.Intents = false
	testPolicy(cfg, `auto() :- request("git.push", "github.com/acme/widgets"). deny() :- request("git.push", "github.com/acme/widgets", "main").`)
	cfg = enrolled.Config(t, cfg, time.Now())
	buf := new(lockedAuditBuffer)
	m, err := NewUnlocked(cfg, auditlog.New(buf, 200), WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(judge.Client()))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, a := registerT3Peer(t, m, "alpha")
	_, b := registerT3Peer(t, m, "beta")

	if a.ID() == b.ID() || a.principal().ExternalID() != "alpha" || b.principal().ExternalID() != "beta" {
		t.Fatal("shared principal")
	}
	const write = "github:contents:write"
	const dev = "acme/widgets@dev"
	const stage = "acme/widgets@staging"
	alpha, beta := tryAccess{t, m, a}, tryAccess{t, m, b}
	checkCounts := func(total, direct, unfamiliar float64, level string) {
		t.Helper()
		if strings.Contains(buf.String(), "future-private-source") || strings.Contains(buf.String(), firstMessage) {
			t.Fatal("logged T3 source or message text")
		}
		for _, line := range slices.Backward(logLines(t, []byte(buf.String()))) {
			if line["msg"] == "auto_decision" && line["conversation_pages"] != nil {
				if line["conversation_user_messages"] != total || line["conversation_direct_messages"] != direct ||
					line["conversation_unknown_sources"] != unfamiliar || line["level"] != level {
					t.Fatalf("unexpected T3 attribution metrics: %+v", line)
				}
				return
			}
		}
		t.Fatal("missing T3 decision event")
	}
	alpha.want(false, write, "acme/widgets@main")
	if reads.Load() != 0 {
		t.Fatal("contacted T3 on explicit deny")
	}
	agentOnly.Store(true)
	alpha.want(false, write, dev)
	checkCounts(0, 0, 0, "INFO")
	agentOnly.Store(false)
	forwarded.Store(true)
	alpha.want(false, write, dev)
	checkCounts(1, 0, 0, "INFO")
	forwarded.Store(false)
	unknown.Store(true)
	alpha.want(false, write, dev)
	checkCounts(1, 0, 1, "WARN")
	unknown.Store(false)
	if modelCalls.Load() != 0 {
		t.Fatal("chat without direct user messages reached the model")
	}
	alpha.want(true, write, dev)
	beta.want(true, write, stage)
	checkCounts(1, 1, 0, "INFO")
	if modelCalls.Load() != 2 {
		t.Fatal("unexpected policy calls")
	}
	alpha.want(false, write, stage)
	beta.want(false, write, dev)
	before := modelCalls.Load()
	for _, tc := range []struct {
		name string
		flag *atomic.Bool
	}{
		{"different thread", &crossed}, {"forwarded user", &forwarded}, {"agent only", &agentOnly}, {"partial thread", &partial}, {"offline", &offline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.flag.Store(true)
			if tc.flag == &agentOnly || tc.flag == &forwarded {
				alpha.want(false, write, dev)
			} else if _, err := authorizeTool(t, m, a, write, dev); !errors.Is(err, ErrPolicyUnavailable) {
				t.Fatalf("unverified thread should not look like a refusal: %v", err)
			}
			if historyFor(t, m, a).Current != 0 {
				t.Fatal("old policy remained active")
			}
			tc.flag.Store(false)
			alpha.want(true, write, dev)
		})
	}
	if modelCalls.Load() != before {
		t.Fatal("called model on an unverified conversation")
	}
}

func registerT3Peer(t *testing.T, m *Manager, thread string) (*http.Request, Identity) {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body enrollproto.EnrollRequest
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
			t.Fatal(e)
		}
		body.ExternalID = thread
		data, _ := json.Marshal(body)
		r.Body = io.NopCloser(bytes.NewReader(data))
		r.ContentLength = int64(len(data))
		m.AgentHandler().ServeHTTP(w, r)
	})
	req, _ := enrolled.Request(t, h, enrolled.Origin, enrolled.Token)
	req.Header.Set("X-Thread-Id", "ignored")
	return req, admitTestPeer(t, m, req)
}

func TestGuidanceFollowsAuthenticatedClient(t *testing.T) {
	const task = "Implement the Hermes relay fix."
	const t3 = "Sign the commits for every requested change."
	const hermes = "Wait for an explicit signing request."
	const policy = `auto() :- request("sign.commit").`
	at := time.Now().UTC().Add(-time.Minute)
	chat := t3mcp.New(t, func(a t3mcp.Arguments) any {
		return map[string]any{
			"thread": map[string]any{"threadId": a.ThreadID, "updatedAt": at},
			"items": []any{map[string]any{
				"itemId": "u", "position": 0, "type": "user_message", "createdBy": "user",
				"creationSource": "web", "sourceThreadId": a.ThreadID, "text": task, "updatedAt": at,
			}},
			"hasMore": false,
		}
	})
	srv, state := newFakeDeciderServer(t, func(_ *http.Request, body []byte) (int, string) {
		if !bytes.Contains(body, []byte(task)) {
			t.Error("missing task")
		}
		if bytes.Contains(body, []byte(t3)) {
			return http.StatusOK, policyResponse(task, `allow() :- request("sign.commit").`)
		}
		return http.StatusOK, policyResponse("", "deny().")
	})
	cfg := enrolled.Config(t, intentTestConfig(t, srv.URL), time.Now())
	cfg.PolicyAgent.T3 = &config.T3Config{Endpoint: chat, Client: "t3", Token: secret.New(t3mcp.Token)}
	cfg.Clients = map[string]config.ClientConfig{
		"t3":     {TokenHash: config.HashClientToken(enrolled.Token), Policy: policy, Guidance: t3},
		"hermes": {TokenHash: config.HashClientToken(sigmaToken), Policy: policy, Guidance: hermes},
		"other":  {TokenHash: config.HashClientToken(otherToken), Policy: policy},
	}
	m, err := NewUnlocked(cfg, nil, WithDeciderHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	// Neither the thread ID nor the message can select another client's guidance.
	_, editor := registerT3Peer(t, m, "hermes")
	_, assistant := enrollClientIdentity(t, m, sigmaToken)
	peer, other := enrollClientIdentity(t, m, otherToken)
	caps := control(m, t.Context(), peer, http.MethodGet, routeCapabilities, "")
	if caps.Code != http.StatusOK || strings.Contains(caps.Body.String(), t3) || strings.Contains(caps.Body.String(), hermes) {
		t.Error("expected capabilities without another client's guidance")
	}
	for _, id := range []Identity{editor, assistant, other} {
		if id.Client() != "t3" {
			it, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: task})
			if err != nil {
				t.Fatal(err)
			}
			approveIntentForTest(t, m, it.RequestID, "alice")
		}
		before := state.callCount()
		tryAccess{t, m, id}.want(id.Client() == "t3", "sign:commit", "")
		state.mu.Lock()
		body, calls := string(state.lastBody), state.calls
		state.mu.Unlock()
		want := cfg.Clients[id.Client()].Guidance
		if calls <= before || strings.Contains(body, "# Operator guidance") != (want != "") ||
			strings.Contains(body, t3) != (want == t3) || strings.Contains(body, hermes) != (want == hermes) {
			t.Errorf("missing or mixed guidance for %s", id.Client())
		}
	}
}

func TestT3PolicyAndCursorAcrossRestart(t *testing.T) {
	const n = 2155
	const summary = "private summary from the earlier exchanges"
	const report = "a private status message from the agent"
	const approved = "Proceed with the staging push."
	var pages, fullReads, judgments, summaries atomic.Int32
	var amend, offline, withApproval atomic.Bool
	now, advance := reviewTestClock()
	at := now().Add(-time.Minute)
	endpoint := t3mcp.New(t, func(a t3mcp.Arguments) any {
		pages.Add(1)
		if a.ThreadID != "alpha" || offline.Load() {
			return nil
		}
		total := n
		if amend.Load() {
			total++
		}
		start := total - 1
		if a.After != nil {
			if *a.After < 0 {
				fullReads.Add(1)
			}
			start = (*a.After + 1 + 3) / 4
		}
		end := min(start+38, total)
		items := []any{}
		for i := start; i < end; i++ {
			kind, by, source, body := "assistant_message", "agent", "provider", report+strings.Repeat("x", 280)
			if i%4 == 0 || i >= n-1 {
				kind, by, source, body = "user_message", "user", "web", "Explain the current status"
			}
			if i == n-1 {
				body = firstMessage
			}
			if i == n {
				body = followUp
			}
			items = append(items, map[string]any{"itemId": fmt.Sprint("msg", i), "position": 4 * i, "type": kind, "createdBy": by, "creationSource": source, "text": body, "updatedAt": at.Add(time.Duration(i) * time.Millisecond)})
		}
		return map[string]any{"thread": map[string]any{"threadId": "alpha", "itemCount": total * 4, "updatedAt": at.Add(time.Duration(total) * time.Millisecond)}, "items": items, "hasMore": end < total, "nextPosition": (end - 1) * 4}
	})
	judge, _ := newFakeDeciderServer(t, func(_ *http.Request, body []byte) (int, string) {
		if bytes.Contains(body, []byte("Update a short factual summary")) {
			summaries.Add(1)
			return 200, policyResponse("", summary)
		}
		judgments.Add(1)
		if !bytes.Contains(body, []byte(summary)) || !bytes.Contains(body, []byte(firstMessage)) {
			t.Error("policy writer missing compacted history or latest instruction")
		}
		if bytes.Contains(body, []byte(approved)) != withApproval.Load() {
			t.Error("policy writer received the wrong approved messages")
		}
		if bytes.Contains(body, []byte(followUp)) {
			return 200, policyResponse("", nextPolicy)
		}
		return 200, policyResponse("", firstPolicy)
	})
	cfg := intentTestConfig(t, judge.URL+"/v1/responses")
	cfg.PolicyAgent.T3 = &config.T3Config{Endpoint: endpoint, Client: enrolled.Client, Token: secret.New(t3mcp.Token)}
	testPolicy(cfg, `auto() :- request("git.push","github.com/acme/widgets").`)
	cfg = enrolled.Config(t, cfg, now())
	open := func(log *auditlog.Logger) *Manager {
		m, err := NewUnlocked(cfg, log, WithClock(now), WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(judge.Client()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	m := open(nil)
	req, id := registerT3Peer(t, m, "alpha")
	caps, err := m.Capabilities(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	stable := strings.TrimPrefix(caps.HistoryURL, cfg.StatusPage.BaseURL+"/policy/")
	if len(stable) != 64 || stable == id.ID() {
		t.Fatal("missing or non-opaque history link")
	}
	const write = "github:contents:write"
	const dev = "acme/widgets@dev"
	const staging = "acme/widgets@staging"
	check := func(want bool, target string, expectedPages int32) {
		t.Helper()
		pages.Store(0)
		began := time.Now()
		if offline.Load() {
			if _, err := authorizeTool(t, m, id, write, target); !errors.Is(err, ErrPolicyUnavailable) {
				t.Fatalf("offline T3: %v", err)
			}
		} else {
			tryAccess{t, m, id}.want(want, write, target)
		}
		t.Logf("%d T3 pages, %d summaries, %d judgments, %v elapsed (localhost)", pages.Load(), summaries.Load(), judgments.Load(), time.Since(began))
		if pages.Load() != expectedPages {
			t.Fatalf("T3 read %d pages, expected %d", pages.Load(), expectedPages)
		}
	}
	check(true, dev, 59) // 57 data pages, a final consistency check, and the post-model read.
	check(true, dev, 1)
	before := historyFor(t, m, id)
	if before.Current != 1 || !before.Truncated || summaries.Load() == 0 || judgments.Load() != 1 {
		t.Fatal("missing initial policy, compaction or history")
	}
	count := summaries.Load()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(dbPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{firstMessage, report, summary, "git.push"} {
		if !bytes.Contains(raw, []byte(text)) {
			t.Error("expected readable T3 history, summary and policy")
		}
	}
	if bytes.Contains(raw, []byte(t3mcp.Token)) {
		t.Error("T3 credential reached the database")
	}
	traceDir := t.TempDir()
	dir, err := auditlog.OpenDir(traceDir)
	if err != nil {
		t.Fatal(err)
	}
	audit := new(lockedAuditBuffer)
	m = open(auditlog.New(audit, 200, auditlog.WithDir(dir), auditlog.WithLevel(slog.LevelDebug), auditlog.WithPolicyTrace(id.AgentID())))
	pages.Store(0)
	if _, err := m.PolicyHistory(t.Context(), stable, "someone"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("non-owner history: %v", err)
	}
	restored, err := m.PolicyHistory(t.Context(), stable, "alice")
	if err != nil || restored.Current != 0 || !slices.Equal(restored.Events, before.Events) || pages.Load() != 0 {
		t.Fatalf("idle history after restart: %d events, %d current, %d reads, %v", len(restored.Events), restored.Current, pages.Load(), err)
	}
	snap, err := m.StatusSnapshot(t.Context())
	if err != nil || len(snap.Sessions) != 0 || len(snap.IdleParents) != 0 || len(snap.PastAgents) != 1 || snap.PastAgents[0].HistoryID != stable {
		t.Fatalf("dormant agent not discoverable: %v", err)
	}
	id = admitTestPeer(t, m, req)
	if fresh, err := m.Capabilities(t.Context(), id); err != nil || fresh.HistoryURL != caps.HistoryURL || len(fresh.LiveGrantTerms) != 0 {
		t.Fatal("link changed or live grant restored")
	}
	check(true, dev, 2) // Recheck, write a fresh policy, then recheck again.
	if summaries.Load() != count || judgments.Load() != 2 || fullReads.Load() != 1 {
		t.Fatal("recomputed a summary or reused old authority")
	}
	checkLocalTrace(t, traceDir, audit.String(), id.AgentID(), firstMessage, summary)
	after := historyFor(t, m, id)
	if after.Current != 2 || after.Sequence <= before.Sequence || after.Sequence > before.Sequence+8 {
		t.Fatal("duplicate transcript or revision sequence reset")
	}
	amend.Store(true)
	check(false, dev, 2)
	check(true, staging, 1)
	if fullReads.Load() != 1 || judgments.Load() != 3 {
		t.Error("a new instruction did not amend the policy incrementally")
	}
	advance(24 * time.Hour)
	check(false, staging, 1)
	if judgments.Load() != 3 || summaries.Load() != count {
		t.Fatal("a paused policy called the model")
	}
	// No new T3 input. A reviewed message can resume, and later withdrawing
	// just that tail must not cause another summary of the unaffected prefix.
	message := askPolicy(t, m, id, CreateIntentInput{Text: approved})
	withApproval.Store(true)
	check(true, staging, 2)
	if _, err := m.DeleteIntent(t.Context(), id, message); err != nil {
		t.Fatal(err)
	}
	withApproval.Store(false)
	check(true, staging, 2)
	if fullReads.Load() != 1 || summaries.Load() != count || judgments.Load() != 5 {
		t.Fatal("reread or resummarized the unchanged prefix")
	}
	offline.Store(true)
	check(false, staging, 1)
	after = historyFor(t, m, id)
	if after.Current != 0 || after.Events[len(after.Events)-1].Source != "Conversation Unavailable" {
		t.Fatal("T3 outage left stale authority or displayed an intentional denial")
	}
}

func TestLogsDistinguishOutageSupersessionAndRefusal(t *testing.T) {
	const allow = "Read Baxter's logs to diagnose gateway failures"
	const deny = "Do not read Baxter's logs"
	var down, failModel, changeDuringWrite, amended atomic.Bool
	now := time.Now().UTC().Add(-time.Minute)
	endpoint := t3mcp.New(t, func(a t3mcp.Arguments) any {
		if down.Load() {
			return nil
		}
		texts := []string{allow}
		if amended.Load() {
			texts = append(texts, deny)
		}
		var items []any
		for i, text := range texts {
			items = append(items, map[string]any{"itemId": fmt.Sprint("user", i), "position": i, "type": "user_message", "createdBy": "user", "creationSource": "web", "text": text, "updatedAt": now.Add(time.Duration(i) * time.Second)})
		}
		return map[string]any{"thread": map[string]any{"threadId": a.ThreadID, "updatedAt": now.Add(time.Duration(len(items)) * time.Second)}, "items": items, "hasMore": false}
	})
	judge, _ := newFakeDeciderServer(t, func(_ *http.Request, body []byte) (int, string) {
		if failModel.Load() {
			return 503, "private upstream error"
		}
		if changeDuringWrite.Swap(false) {
			amended.Store(true)
		}
		if bytes.Contains(body, []byte(deny)) {
			return 200, policyResponse(deny, `deny() :- request("baxter.logs").`)
		}
		return 200, policyResponse(allow, `allow() :- request("baxter.logs").`)
	})
	cfg := intentTestConfig(t, judge.URL+"/v1/responses")
	cfg.PolicyAgent.T3 = &config.T3Config{Endpoint: endpoint, Client: enrolled.Client, Token: secret.New(t3mcp.Token)}
	cfg.PolicyAgent.Intents = false
	testPolicy(cfg, `allow() :- request("baxter.logs", A), matches(A, "{agent}").
auto() :- request("baxter.logs").`)
	buf := new(lockedAuditBuffer)
	m, err := newTestManager(t, cfg, auditlog.New(buf, 200), WithDeciderHTTPClient(judge.Client()))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	req, id := registerT3Peer(t, m, "logs")
	stable := historyID(cfg.AgentIdentity.NamespaceID, id.principal().Name())
	check := func(failure string, calls float64) {
		t.Helper()
		res := control(m, t.Context(), req, http.MethodGet, routeLogs, "")
		problem := controlProblem(t, res, http.StatusBadGateway)
		if problem.Code != errcode.UpstreamUnavailable || len(problem.Need) != 0 || problem.Message != PolicyUnavailableMessage {
			t.Fatalf("expected a retryable check failure: %+v", problem)
		}
		h, err := m.PolicyHistory(t.Context(), stable, cfg.Owner)
		if err != nil || len(h.Events) == 0 || h.Current != 0 || h.Events[len(h.Events)-1].Source != failure {
			t.Fatalf("missing %q: history %v, %v", failure, h.Events, err)
		}
		lines := logLines(t, []byte(buf.String()))
		slices.Reverse(lines)
		i := slices.IndexFunc(lines, func(line map[string]any) bool { return line["msg"] == "auto_decision" })
		if i < 0 {
			t.Fatal("no decision event")
		}
		entry := lines[i]
		if entry["decision"] != "error" || entry["reason"] == "denied" || entry["judge_calls"] != calls || entry["caller_gone"] != false {
			t.Fatalf("misclassified audit: %+v", entry)
		}
		for _, field := range []string{"duration_ms", "conversation_ms", "conversation_pages", "conversation_page_ms", "judge_ms", "summary_ms"} {
			if _, ok := entry[field].(float64); !ok {
				t.Errorf("missing timing %s", field)
			}
		}
		for _, private := range []string{allow, deny, "private upstream error", t3mcp.Token} {
			if strings.Contains(buf.String(), private) {
				t.Fatal("leaked private material in decision metrics")
			}
		}
	}
	down.Store(true)
	check("Conversation Unavailable", 0)
	down.Store(false)
	failModel.Store(true)
	check("Policy Unavailable", 1)
	failModel.Store(false)
	changeDuringWrite.Store(true)
	check("Policy Draft Discarded", 1)
	p := controlProblem(t, control(m, t.Context(), req, http.MethodGet, routeLogs, ""), http.StatusForbidden)
	if p.Code != errcode.GrantMissing {
		t.Fatalf("actual policy refusal: %+v", p)
	}
	// Even when a gateway-wide read fails, an agent can diagnose that
	// request using just its own events. Do not rely on access to stderr.
	own := control(m, t.Context(), req, http.MethodGet, routeLogs+"?agent="+id.AgentID(), "")
	if own.Code != http.StatusOK {
		t.Fatalf("own events: HTTP %d", own.Code)
	}
	for _, private := range []string{allow, deny, "private upstream error", t3mcp.Token, "deny()"} {
		if strings.Contains(own.Body.String(), private) {
			t.Fatal("scoped read leaked private material")
		}
	}
	var reasons []string
	for _, e := range logLines(t, own.Body.Bytes()) {
		if e["agent_id"] != id.AgentID() {
			t.Fatal("scoped read returned an unrelated event")
		}
		if e["msg"] == "auto_decision" && e["policy_source"] == "agent" {
			reason, _ := e["reason"].(string)
			reasons = append(reasons, reason)
			if reason == "http_status" && e["model_status"] != float64(http.StatusServiceUnavailable) {
				t.Error("missing model status in scoped read")
			}
		}
	}
	if !slices.Equal(reasons, []string{"conversation_unavailable", "http_status", "instructions_changed", "policy_deny"}) {
		t.Errorf("unexpected scoped decision reasons: %v", reasons)
	}
}
func checkLocalTrace(t *testing.T, dir, audit, agent, message, summary string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "policy-input-*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatal("missing local diagnostic file", err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	events := logLines(t, data)
	if len(events) != 1 || events[0]["agent_id"] != agent || events[0]["decision_id"] == nil ||
		!bytes.Contains(data, []byte(message)) || !bytes.Contains(data, []byte(summary)) || bytes.Contains(data, []byte(t3mcp.Token)) {
		t.Fatal("expected a single prompt with the current instruction and compacted history")
	}
	if strings.Contains(audit, summary) || strings.Contains(audit, "policy_input") {
		t.Fatal("the model input reached the ordinary archive")
	}
	for _, row := range logLines(t, []byte(audit)) {
		if row["msg"] == "auto_decision" && row["decision_id"] == events[0]["decision_id"] && row["reasoning_effort"] == "low" {
			return
		}
	}
	t.Fatal("no decision with the matching ID and reasoning effort")
}
