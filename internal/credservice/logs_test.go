package credservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/grants/grantval"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/auditlog/logpolicy"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

type logsTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *logsTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *logsTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func logsConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := concConfig(t)
	return cfg
}

// logLines decodes a /gw/v1/logs body into one JSON object per line.
func logLines(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range bytes.SplitSeq(bytes.TrimSuffix(body, []byte("\n")), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("log line %q is not JSON: %v", line, err)
		}
		out = append(out, entry)
	}
	return out
}

func hasLogEntry(lines []map[string]any, msg, principal string) bool {
	for _, l := range lines {
		if l["msg"] == msg && (principal == "" || l["principal_id"] == principal) {
			return true
		}
	}
	return false
}

func grantLogs(t *testing.T, m *Manager, peer *http.Request) *ApproveRequestResult {
	t.Helper()
	sub := controlResult[CreateIntentResult](t, control(m, t.Context(), peer, http.MethodPost, routeIntents, `{"policy":"allow() :- request(\"baxter.logs\")."}`), http.StatusOK)
	if sub.Status != RequestPending {
		t.Fatalf("gateway:logs request = %+v, want pending approval", sub)
	}
	return approveRequest(t, m, sub.RequestID)
}

func TestAgentLogsNeedsGrant(t *testing.T) {
	m := newConcManager(t, logsConfig(t))
	peer, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)

	p := controlProblem(t, control(m, t.Context(), peer, http.MethodGet, routeLogs, ""), http.StatusForbidden)
	if p.Code != errcode.GrantMissing || len(p.Need) != 1 || p.Need[0] != (GrantNeed{Permission: logpolicy.PermLogs, Ask: grantval.AskPolicy}) {
		t.Fatalf("logs without a grant = %+v, want grant_missing naming gateway:logs", p)
	}

	// A grant for something else is not enough either.
	sign := propose(t, m, admitTestPeer(t, m, peer), signPolicy)
	approveRequest(t, m, sign.RequestID)
	p = controlProblem(t, control(m, t.Context(), peer, http.MethodGet, routeLogs, ""), http.StatusForbidden)
	if p.Code != errcode.GrantMissing || len(p.Need) != 1 || p.Need[0].Permission != logpolicy.PermLogs {
		t.Fatalf("logs with only sign:commit = %+v, want grant_missing naming gateway:logs", p)
	}

	rec := control(m, t.Context(), peer, http.MethodPost, routeLogs, "")
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST logs = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	if rec := control(m, t.Context(), peer, http.MethodGet, routeLogs+"?until=1h", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("logs with a query = %d, want 400", rec.Code)
	}
}

func TestAgentLogsNeedSaysPolicyRefuses(t *testing.T) {
	cfg := concConfig(t)
	testPolicy(cfg, `allow() :- request("sign.commit").`)
	m := newConcManager(t, cfg)
	peer, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)

	p := controlProblem(t, control(m, t.Context(), peer, http.MethodGet, routeLogs, ""), http.StatusForbidden)
	if p.Code != errcode.GrantMissing || len(p.Need) != 1 ||
		p.Need[0] != (GrantNeed{Permission: logpolicy.PermLogs, Refused: true, Ask: grantval.AskNobody}) {
		t.Fatalf("logs without a rule = %+v, want grant_missing naming gateway:logs as refused", p)
	}
}

func TestAgentLogsShowsAllAgentsInWindow(t *testing.T) {
	clock := &logsTestClock{now: time.Now()}
	var out bytes.Buffer
	log := auditlog.New(&out, 5, auditlog.WithClock(clock.Now))
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	other, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	readerID := controlResult[CapabilitiesResult](t, control(m, t.Context(), reader, http.MethodGet, routeCapabilities, ""), http.StatusOK).PrincipalID
	otherID := controlResult[CapabilitiesResult](t, control(m, t.Context(), other, http.MethodGet, routeCapabilities, ""), http.StatusOK).PrincipalID

	log.Info("test_expired_event")
	clock.Advance(auditlog.WindowSpan + time.Minute)
	for range 10 { // more entries than the 5-entry tail holds
		control(m, t.Context(), other, http.MethodGet, routeCapabilities, "")
	}
	grantLogs(t, m, reader)

	rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-ndjson" ||
		rec.Header().Get(enrollproto.LogsTruncatedHeader) != "" {
		t.Fatalf("logs = %d %v: %s", rec.Code, rec.Header(), rec.Body)
	}
	if !strings.Contains(out.String(), rec.Body.String()) {
		t.Fatal("logs body is not Baxter's own output lines")
	}
	lines := logLines(t, rec.Body.Bytes())
	if hasLogEntry(lines, "test_expired_event", "") {
		t.Fatal("logs include an entry older than seven days")
	}
	otherControl := 0
	for _, l := range lines {
		if l["msg"] == "agent_control" && l["principal_id"] == otherID {
			otherControl++
		}
	}
	if otherControl != 10 {
		t.Fatalf("logs show %d of the other agent's 10 control entries", otherControl)
	}
	if !hasLogEntry(lines, "intent_approved", "") || !hasLogEntry(lines, "request_created", "") {
		t.Fatal("logs miss the reader's own request and approval")
	}

	// The read is itself logged, with the reader and its grant.
	total := len(lines)
	m.core.audit.wait()
	lines = logLines(t, control(m, t.Context(), reader, http.MethodGet, routeLogs, "").Body.Bytes())
	if !hasLogEntry(lines, "gateway_logs_read_started", readerID) || !hasLogEntry(lines, "gateway_logs_read", readerID) {
		t.Fatal("the first read is not in the log")
	}
	for _, l := range lines {
		if l["msg"] == "gateway_logs_read" && (l["grant"] == "" || l["lines"] != float64(total) || l["bytes"] != float64(rec.Body.Len()) || l["complete"] != true) {
			t.Fatalf("incorrect log transfer totals: %v", l)
		}
	}
}

func TestAgentLogsByEnrollment(t *testing.T) {
	cfg := logsConfig(t)
	testPolicy(cfg, `allow() :- request("baxter.logs", A), matches(A, "{agent}").
approval() :- request("baxter.logs").`)
	m := newConcManager(t, cfg)
	reader, id := enrollTestPeer(t, m)
	_, other := enrollTestPeer(t, m)
	get := func(query string) *httptest.ResponseRecorder {
		return control(m, t.Context(), reader, http.MethodGet, routeLogs+query, "")
	}
	for _, invalid := range []string{"agent=", "agent=%20", "agent=other&agent=someone", "agent=an%2Fid", "agent=*", "agent=bright-fern-01"} {
		if rec := get("?" + invalid); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", invalid, rec.Code)
		}
	}
	own, theirs := id.AgentID(), other.AgentID()
	m.log.Info("gateway_event")
	m.log.Info("mine", "agent_id", own, "log_agent_id", theirs)
	m.log.Info("theirs", "agent_id", theirs, "text", own)
	allowed := func(agent, event string) {
		t.Helper()
		rec := get("?agent=" + agent + "&since=1h")
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Length") != "" {
			t.Fatalf("read for %s: %d %v", agent, rec.Code, rec.Header())
		}
		lines := logLines(t, rec.Body.Bytes())
		for _, line := range lines {
			if line["agent_id"] != agent {
				t.Fatalf("read for %s leaked %v", agent, line["msg"])
			}
		}
		if !hasLogEntry(lines, event, "") {
			t.Errorf("missing %s for %s", event, agent)
		}
	}
	denied := func(query, target string) {
		t.Helper()
		p := controlProblem(t, get(query), http.StatusForbidden)
		if p.Code != errcode.GrantMissing || len(p.Need) != 1 || p.Need[0].Target != target || p.Need[0].Ask != grantval.AskPolicy {
			t.Fatalf("%s: unexpected remediation %+v", query, p)
		}
	}
	allowed(own, "mine")
	denied("", "")
	denied("?agent="+theirs, theirs)
	req := propose(t, m, id, `allow() :- request("baxter.logs", "`+theirs+`").`)
	approveRequest(t, m, req.RequestID)
	allowed(theirs, "theirs")
	denied("", "")
	denied("?agent="+theirs+"-2", theirs+"-2")
	allowed(own, "gateway_logs_read")
	var audited bool
	for _, line := range logLines(t, get("?agent="+own).Body.Bytes()) {
		if line["msg"] == "gateway_logs_read" && line["agent_id"] == own && line["log_agent_id"] == theirs {
			audited = true
		}
	}
	if !audited {
		t.Fatal("no record of the reader and the agent whose log was read")
	}
	// Withdraw just the approval for the other agent during the transfer.
	m.log.Info("next", "agent_id", theirs)
	stream := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+routeLogs+"?agent="+theirs, nil)
	stream.TLS = reader.TLS
	rec := &revokingRecorder{ResponseRecorder: httptest.NewRecorder(), revoke: func() error {
		_, err := m.DeleteIntent(t.Context(), id, req.IntentID)
		return err
	}}
	wantLogStreamAbort(t, m.AgentHandler(), rec, stream)
	got := logLines(t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || rec.err != nil || len(got) != 1 || got[0]["agent_id"] != theirs {
		t.Fatalf("withdrew approval mid-stream: HTTP %d, %d lines, err %v", rec.Code, len(got), rec.err)
	}
	denied("?agent="+theirs, theirs)
	allowed(own, "mine")
}

func TestAgentLogsSizeLimit(t *testing.T) {
	log := auditlog.New(io.Discard, 0, auditlog.WithWindowMaxBytes(4096))
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	grantLogs(t, m, reader)
	for range 50 {
		control(m, t.Context(), reader, http.MethodGet, routeCapabilities, "")
	}
	rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	if rec.Code != http.StatusOK || rec.Header().Get(enrollproto.LogsTruncatedHeader) != "true" {
		t.Fatalf("logs over the size limit = %d %v", rec.Code, rec.Header())
	}
	if rec.Body.Len() > 4096 || rec.Body.Len() == 0 {
		t.Fatalf("logs body is %d bytes, want 1..4096", rec.Body.Len())
	}
	lines := logLines(t, rec.Body.Bytes())
	if hasLogEntry(lines, "intent_approved", "") {
		t.Fatal("the oldest entries were kept past the size limit")
	}
}

// Requests without a verified client certificate or bootstrap token are
// logged to the output stream but kept out of the window, so a flood of them
// cannot push out the last seven days.
func TestAgentLogsWindowSurvivesUnauthenticatedFlood(t *testing.T) {
	var out bytes.Buffer
	var outMu sync.Mutex
	log := auditlog.New(&lockedWriter{mu: &outMu, w: &out}, 0, auditlog.WithWindowMaxBytes(16<<10))
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	grantLogs(t, m, reader)

	h := m.AgentHandler()
	for range 200 {
		for _, req := range []*http.Request{
			httptest.NewRequest(http.MethodGet, enrolled.Origin+routeCapabilities, nil),
			httptest.NewRequest(http.MethodGet, enrolled.Origin+routeLogs, nil),
			httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteEnroll, strings.NewReader("{}")),
			httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteEnrollCheck, strings.NewReader("{}")),
			httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteRenew, strings.NewReader("{}")),
		} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s without credentials = %d, want 401", req.Method, req.URL.Path, rec.Code)
			}
		}
		bad := httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteEnroll, strings.NewReader("{}"))
		bad.Header.Set("Authorization", "Bearer not-a-bootstrap-token")
		h.ServeHTTP(httptest.NewRecorder(), bad)
	}
	outMu.Lock()
	written := out.String()
	outMu.Unlock()
	if strings.Count(written, `"outcome":"unauthorized"`) < 600 || strings.Count(written, `"principal_id":"","status":401`) < 400 {
		t.Fatal("the unauthenticated requests are missing from the output stream")
	}

	rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	if rec.Code != http.StatusOK || rec.Header().Get(enrollproto.LogsTruncatedHeader) != "" {
		t.Fatalf("logs after the flood = %d %v, want the untruncated window", rec.Code, rec.Header())
	}
	lines := logLines(t, rec.Body.Bytes())
	if !hasLogEntry(lines, "intent_approved", "") || !hasLogEntry(lines, "request_created", "") {
		t.Fatal("the flood pushed the reader's request and approval out of the window")
	}
	for _, l := range lines {
		if l["status"] == float64(http.StatusUnauthorized) || l["outcome"] == "unauthorized" {
			t.Fatalf("window holds an unauthenticated line: %v", l)
		}
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

// logsDenied checks that a logs read was refused and disclosed no log line.
func logsDenied(t *testing.T, rec *httptest.ResponseRecorder, what string) {
	t.Helper()
	if rec.Code == http.StatusOK || rec.Header().Get("Content-Type") == "application/x-ndjson" ||
		bytes.Contains(rec.Body.Bytes(), []byte(`"msg":`)) {
		t.Fatalf("logs %s = %d %v: %s, want a refusal without log lines", what, rec.Code, rec.Header(), rec.Body)
	}
}

// Log access ends with the grant: revoked by the approver, expired, or
// released by the agent.
func TestAgentLogsEndWithGrant(t *testing.T) {
	for _, end := range []string{"revoke", "expire", "release"} {
		t.Run(end, func(t *testing.T) {
			clock := &logsTestClock{now: time.Now()}
			log := auditlog.New(io.Discard, 0, auditlog.WithClock(clock.Now))
			m, err := newTestManager(t, logsConfig(t), log, WithClock(clock.Now))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.Close() })
			reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
			approved := grantLogs(t, m, reader)
			if rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, ""); rec.Code != http.StatusOK {
				t.Fatalf("logs with the grant = %d: %s", rec.Code, rec.Body)
			}
			switch end {
			case "revoke":
				auth, err := m.Authorize(t.Context(), admitTestPeer(t, m, reader), logpolicy.Pair())
				if err != nil {
					t.Fatal(err)
				}
				if err := m.RevokeIntent(t.Context(), auth.SessionID, approved.IntentID, concApprover, nil); err != nil {
					t.Fatal(err)
				}
			case "expire":
				clock.Advance(approved.ExpiresAt.Sub(clock.Now()) + time.Second)
			case "release":
				if _, err := m.DeleteIntent(t.Context(), admitTestPeer(t, m, reader), approved.IntentID); err != nil {
					t.Fatal(err)
				}
			}
			rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
			logsDenied(t, rec, "after "+end)
			if end != "expire" {
				if p := controlProblem(t, rec, http.StatusForbidden); p.Code != errcode.GrantMissing {
					t.Fatalf("logs after %s = %+v, want grant_missing", end, p)
				}
			}
		})
	}
}

// revokeOnWrite revokes the reader's gateway:logs grant while Baxter
// writes the gateway_logs_read_started line, after the read took its snapshot and
// before it sends the response.
type revokeOnWrite struct {
	mu     sync.Mutex
	revoke func() error
	err    error
	done   bool
}

func (w *revokeOnWrite) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.revoke != nil && !w.done && bytes.Contains(p, []byte(`"msg":"gateway_logs_read_started"`)) {
		w.done = true
		res := make(chan error, 1)
		go func() { res <- w.revoke() }()
		select {
		case w.err = <-res:
		case <-time.After(10 * time.Second):
			w.err = errors.New("revocation blocked on the log write")
		}
	}
	return len(p), nil
}

// A grant revoked after the read took its snapshot, while the read is being
// logged, yields no log lines.
func TestAgentLogsRevokedBeforeWriteSendsNothing(t *testing.T) {
	out := &revokeOnWrite{}
	log := auditlog.New(out, 0)
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	grantLogs(t, m, reader)
	auth, err := m.Authorize(WithoutGrantActivity(t.Context()), admitTestPeer(t, m, reader), logpolicy.Pair())
	if err != nil {
		t.Fatal(err)
	}
	out.mu.Lock()
	out.revoke = func() error {
		return m.RevokeGrant(context.Background(), auth.SessionID, auth.GrantID, concApprover, nil)
	}
	out.mu.Unlock()

	rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	out.mu.Lock()
	done, revokeErr := out.done, out.err
	out.mu.Unlock()
	if !done || revokeErr != nil {
		t.Fatalf("revocation during the read: ran=%v err=%v", done, revokeErr)
	}
	logsDenied(t, rec, "revoked during the read")
}

// deadlineRecorder records the write deadlines a handler sets.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (r *deadlineRecorder) SetWriteDeadline(d time.Time) error {
	r.deadlines = append(r.deadlines, d)
	return nil
}

func TestPolicyResponseDeadlineOnlyForAdmittedOperations(t *testing.T) {
	m := newConcManager(t, logsConfig(t))
	const provider = "/gw/v1/github/test"
	handler := m.AgentHandler(map[string]AgentOperation{
		provider: func(http.ResponseWriter, *http.Request, Identity) int { return http.StatusOK },
	})
	reader, _ := enrolled.Request(t, handler, enrolled.Origin, enrolled.Token)
	for _, tc := range []struct {
		method, route string
		policy        bool
	}{
		{http.MethodGet, routeCapabilities, false},
		{http.MethodGet, routeIntents, false},
		{http.MethodGet, routeTokenize, true},
		{http.MethodPost, routeTokenize, true},
		{http.MethodDelete, routeTokenize + "/invalid", true},
		{http.MethodPost, routeRawRedeem, true},
		{http.MethodPost, sshpolicy.RouteSignCommit, true},
		{http.MethodPost, sshpolicy.RouteSignTag, true},
		{http.MethodPost, provider, true},
	} {
		for _, admitted := range []bool{false, true} {
			req := httptest.NewRequestWithContext(t.Context(), tc.method, enrolled.Origin+tc.route, nil)
			if admitted {
				req.TLS = reader.TLS
			}
			rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			start := time.Now()
			handler.ServeHTTP(rec, req)
			extended := len(rec.deadlines) > 0 && !rec.deadlines[0].Before(start.Add(enrollproto.PolicyResponseTimeout))
			if extended != (tc.policy && admitted) {
				t.Errorf("%s %s admitted=%t got deadlines %v", tc.method, tc.route, admitted, rec.deadlines)
			}
		}
	}
}

// The logs response may be 512 MiB: it gets its own write deadline instead of
// the listener's 30 seconds, which a link below about 9 Mbit/s cannot meet.
func TestAgentLogsExtendsWriteDeadline(t *testing.T) {
	m := newConcManager(t, logsConfig(t))
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	grantLogs(t, m, reader)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+routeLogs, nil)
	req.TLS = reader.TLS
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	start := time.Now()
	m.AgentHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logs = %d: %s", rec.Code, rec.Body)
	}
	if len(rec.deadlines) != 2 {
		t.Fatal("logs need separate authorization and body write deadlines")
	}
	for i, want := range []time.Duration{enrollproto.PolicyResponseTimeout, enrollproto.LogsTransferTimeout} {
		if d := rec.deadlines[i]; d.Before(start.Add(want)) || d.After(time.Now().Add(want)) {
			t.Fatalf("logs deadline %d = %v after request, want %v", i, d.Sub(start), want)
		}
	}
}

// revokingRecorder revokes the grant once the first log line is written.
type revokingRecorder struct {
	*httptest.ResponseRecorder
	revoke  func() error
	err     error
	revoked bool
}

func (r *revokingRecorder) Write(p []byte) (int, error) {
	n, err := r.ResponseRecorder.Write(p)
	if !r.revoked {
		r.revoked = true
		r.err = r.revoke()
	}
	return n, err
}

func wantLogStreamAbort(t *testing.T, h http.Handler, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	defer func() {
		if p := recover(); p != http.ErrAbortHandler {
			t.Fatalf("expected HTTP stream abort, got %v", p)
		}
	}()
	h.ServeHTTP(w, r)
}

// A grant revoked at a newline still produces a failed transfer.
func TestAgentLogsStopWhenGrantEndsMidStream(t *testing.T) {
	m := newConcManager(t, logsConfig(t))
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	grantLogs(t, m, reader)
	auth, err := m.Authorize(WithoutGrantActivity(t.Context()), admitTestPeer(t, m, reader), logpolicy.Pair())
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+routeLogs, nil)
	req.TLS = reader.TLS
	rec := &revokingRecorder{ResponseRecorder: httptest.NewRecorder(), revoke: func() error {
		return m.RevokeGrant(context.Background(), auth.SessionID, auth.GrantID, concApprover, nil)
	}}
	wantLogStreamAbort(t, m.AgentHandler(), rec, req)
	if !rec.revoked || rec.err != nil {
		t.Fatalf("revocation mid-stream: ran=%v err=%v", rec.revoked, rec.err)
	}
	if lines := bytes.Count(rec.Body.Bytes(), []byte("\n")); lines != 1 {
		t.Fatalf("sent %d lines after the grant was revoked, want only the first line", lines)
	}
	m.core.audit.wait()
	for _, line := range logLines(t, bytes.Join(m.log.Window().Lines, nil)) {
		if line["msg"] == "gateway_logs_read" && line["complete"] == false && line["lines"] == float64(1) && line["bytes"] == float64(rec.Body.Len()) {
			return
		}
	}
	t.Fatal("no record of the interrupted transfer")
}

func TestAgentLogsClientPolicy(t *testing.T) {
	cfg := concConfig(t)
	testPolicy(cfg, `allow() :- request("baxter.logs").`)
	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	for range 2 {
		if rec := control(m, t.Context(), peer, http.MethodGet, routeLogs, ""); rec.Code != http.StatusOK {
			t.Fatalf("logs: %d %s", rec.Code, rec.Body)
		}
	}
}

// A Baxter with a log directory shows more than a day, also from before a restart. Without one,
// it says that it cannot.
func TestAgentLogsSince(t *testing.T) {
	path := t.TempDir()
	past, err := auditlog.OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	long := time.Now().Add(-10 * 24 * time.Hour).UTC()
	old := fmt.Sprintf(`{"time":%[1]q,"level":"INFO","msg":"test_old_event","agent_id":"bright-fern"}
{"time":%[1]q,"level":"WARN","msg":"other_agent","agent_id":"bright-fern2"}
{"time":%[1]q,"level":"DEBUG","msg":"auto_decision_detail","agent_id":"bright-fern"}
`, long.Format(time.RFC3339Nano))
	if err := os.WriteFile(filepath.Join(path, "baxter-"+long.Format(time.DateOnly)+".jsonl"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, opts := range [][]auditlog.Option{nil, {auditlog.WithDir(past)}} {
		m, err := newTestManager(t, logsConfig(t), auditlog.New(io.Discard, 0, opts...))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		peer, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
		if rec := control(m, t.Context(), peer, http.MethodGet, routeLogs+"?since=30d", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("without a grant: %d", rec.Code)
		}
		grantLogs(t, m, peer)
		get := func(query string) *httptest.ResponseRecorder {
			return control(m, t.Context(), peer, http.MethodGet, routeLogs+query, "")
		}
		if got := logLines(t, get("").Body.Bytes()); hasLogEntry(got, "test_old_event", "") || !hasLogEntry(got, "intent_approved", "") {
			t.Error("the last week is not right")
		}
		if rec := get("?since=nonsense"); rec.Code != http.StatusBadRequest {
			t.Errorf("a bad time: %d", rec.Code)
		}
		rec := get("?since=30d")
		if opts == nil {
			if p := controlProblem(t, rec, http.StatusBadRequest); !strings.Contains(p.Message, "-log-dir") {
				t.Errorf("without a directory: %+v", p)
			}
			continue
		}
		if got := logLines(t, rec.Body.Bytes()); !hasLogEntry(got, "test_old_event", "") || !hasLogEntry(got, "intent_approved", "") {
			t.Errorf("30 days: %d %s", rec.Code, rec.Body)
		}
		if got := logLines(t, get("?since=2d").Body.Bytes()); hasLogEntry(got, "test_old_event", "") {
			t.Error("2 days reach 10 days back")
		}
		scoped := get("?since=30d&agent=bright-fern")
		if got := logLines(t, scoped.Body.Bytes()); scoped.Code != http.StatusOK || len(got) != 1 || !hasLogEntry(got, "test_old_event", "") {
			t.Errorf("scoped archive: HTTP %d, got %d events, want only the attributed non-verbose event", scoped.Code, len(got))
		}
	}
}

// A retiring process can still be draining audit entries as its successor
// starts. Even a late compaction must not replace the new gateway's log.
func TestRecentLogFollowsNamespaceLock(t *testing.T) {
	cfg := enrolled.Config(t, logsConfig(t), time.Now())
	start := func() (*Manager, *auditlog.Logger) {
		t.Helper()
		log := auditlog.New(io.Discard, 0, auditlog.WithWindowMaxBytes(4096))
		m, err := NewUnlocked(cfg, log, WithPersistentLogWindow())
		if err != nil {
			t.Fatal(err)
		}
		return m, log
	}
	stop := func(m *Manager) {
		t.Helper()
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	}
	first, old := start()
	old.Info("first_process")
	stop(first)
	second, next := start()
	next.Info("second_process")
	for range 24 {
		old.Info("late_shutdown", "pad", strings.Repeat("x", 700))
	}
	stop(second)
	third, restored := start()
	defer stop(third)
	read, err := restored.ReadLogs(t.Context(), auditlog.WindowSpan, "")
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	var content bytes.Buffer
	if err := read.Each(t.Context(), func(line []byte) error { _, err := content.Write(line); return err }); err != nil {
		t.Fatal(err)
	}
	events := logLines(t, content.Bytes())
	if !hasLogEntry(events, "first_process", "") || !hasLogEntry(events, "second_process", "") || hasLogEntry(events, "late_shutdown", "") {
		t.Fatal("late writes from a closed manager replaced the next process's log")
	}
}

// A damaged diagnostic file cannot keep an otherwise valid gateway locked.
func TestRecentLogFailureKeepsServing(t *testing.T) {
	cfg := enrolled.Config(t, logsConfig(t), time.Now())
	testPolicy(cfg, `allow() :- request("baxter.logs").`)
	path := filepath.Join(cfg.AgentIdentity.NameStateDir, "recent.jsonl")
	data := bytes.Repeat([]byte{0xff}, 80)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	log := auditlog.New(io.Discard, 0)
	m, err := NewUnlocked(cfg, log, WithPersistentLogWindow())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	reader, _ := enrollTestPeer(t, m)
	log.Info("after_open_failure")
	logs := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	if logs.Code != http.StatusOK {
		t.Fatalf("logs: HTTP %d", logs.Code)
	}
	events := logLines(t, logs.Body.Bytes())
	if !hasLogEntry(events, "log_window_open_failed", "") || !hasLogEntry(events, "after_open_failure", "") {
		t.Fatal("missing window warning or subsequent event")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
		t.Fatal("overwrote the damaged log")
	}
}
