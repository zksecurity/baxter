//go:build e2e

package e2e_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// TestIntegrationLogs drives the real gw binary against the real Baxter:
// bx logs is refused without a gateway:logs grant and names the command to
// add it, prints every agent's entries as one JSON object per line once the
// grant is approved by a person or by an approval-free rule, logs each read,
// and is refused again after bx rm. It also reads the log over HTTP/3 and
// ends transfers mid-stream, which once crashed Baxter.
func TestIntegrationLogs(t *testing.T) {
	gwBin := buildRunGW(t, t.TempDir())
	gatewayBin := buildGatewayBinary(t)
	for _, tc := range []struct {
		name   string
		access string
	}{
		{name: "approved", access: "approval"},
		{name: "approval-free", access: "allow"},
		{name: "self-only", access: "self"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testGWLogs(t, gwBin, gatewayBin, tc.access)
		})
	}
}

func testGWLogs(t *testing.T, gwBin, gatewayBin, access string) {
	root := t.TempDir()
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	policy := lifecyclePolicy + "\n" + access + `() :- request("baxter.logs").`
	if access == "self" {
		policy = lifecyclePolicy + "\n" + `allow() :- request("baxter.logs", A), matches(A, "{agent}").`
	}
	plain := f.yaml(issuer, "gateway-enrollment", "groups", "owner", policy, ca, enrolled.Token, "")
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	proc := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	env := runTestEnv(root, f)
	workspace := func(name string) func(args ...string) commandResult {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		run := func(extra []string, args ...string) commandResult {
			t.Helper()
			return runCommand(t, dir, append(slices.Clone(env), extra...), gwBin, args...)
		}
		if got := run([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
			t.Fatalf("bx init %s: %+v", name, got)
		}
		return func(args ...string) commandResult {
			t.Helper()
			return run(nil, args...)
		}
	}
	reader := workspace("reader")
	writer := workspace("writer")

	// Enrolling a second agent must also leave entries visible to the reader.
	if got := writer("caps"); got.code != 0 {
		t.Fatalf("writer: %+v", got)
	}
	if access == "self" {
		// No review and no gateway-wide access. A real refusal must
		// remain diagnosable solely from the agent's own log.
		if got := reader("logs"); got.code == 0 || got.out != "" || !strings.Contains(got.err, "grant_missing") {
			t.Fatalf("self-only reader requested the entire log: exit %d: %s", got.code, got.err)
		}
		proc.stop()
		startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
		f.wait(t)
		got := reader("logs", "--self")
		if got.code != 0 || got.err != "" {
			t.Fatalf("self-only reader after restart: exit %d: %s", got.code, got.err)
		}
		var id string
		var before, after time.Time
		denials := 0
		for line := range strings.Lines(got.out) {
			var e struct {
				Agent                            string    `json:"agent_id"`
				Start                            time.Time `json:"gateway_start"`
				Msg, Decision, Operation, Reason string
			}
			if err := json.Unmarshal([]byte(line), &e); err != nil || e.Agent == "" || id != "" && e.Agent != id {
				t.Fatalf("unattributed or unrelated %q event in self-only log (%v)", e.Msg, err)
			}
			id = e.Agent
			if e.Msg == "auto_decision" && e.Operation == "baxter.logs" && e.Decision == "deny" && e.Reason == "no_matching_rule" {
				denials++
				before = e.Start
			}
			if e.Msg == "auto_decision" && e.Operation == "baxter.logs" && e.Decision == "approve" {
				after = e.Start
			}
		}
		if denials != 1 {
			t.Fatalf("got %d pre-restart denials in own log, want one", denials)
		}
		if before.IsZero() || !after.After(before) {
			t.Errorf("a scoped reader cannot identify the restart: %v then %v", before, after)
		}
		if got := writer("logs", "--agent", id); got.code == 0 || got.out != "" || !strings.Contains(got.err, "grant_missing") {
			t.Fatalf("another self-only agent requested the reader's log: exit %d: %s", got.code, got.err)
		}
		return
	}

	refused := func(when string, args ...string) {
		t.Helper()
		got := reader(append([]string{"logs"}, args...)...)
		if got.code == 0 || got.out != "" || !strings.Contains(got.err, "grant_missing") ||
			!strings.Contains(got.err, "bx request --policy") {
			t.Fatalf("bx logs %s: %+v", when, got)
		}
	}
	approve := func(policy string, args ...string) string {
		t.Helper()
		add := reader("request", "--policy", policyPath(t, policy))
		if add.code != 10 {
			t.Fatalf("logs review: %+v", add)
		}
		approvedID := extractCLIField(t, add.out, "intent_id: ")
		refused("while the request is pending", args...)
		link := extractCLIField(t, add.out, "approval_url: ")
		id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
		form := loadForm(t, ui, link, "/approve/"+id+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm approval")
		}
		if got := reader("wait"); got.code != 0 || !strings.Contains(got.out, "status: approved") {
			t.Fatalf("bx wait: %+v", got)
		}
		return approvedID
	}
	var approvedID string
	if access == "approval" {
		refused("before approval")
		approvedID = approve(logsPolicy)
	}

	type entry struct {
		Msg         string `json:"msg"`
		Level       string `json:"level"`
		Time        string `json:"time"`
		PrincipalID string `json:"principal_id"`
		AgentID     string `json:"agent_id"`
	}
	read := func(args ...string) []entry {
		t.Helper()
		got := reader(append([]string{"logs"}, args...)...)
		if got.code != 0 || got.err != "" || !strings.HasSuffix(got.out, "\n") {
			t.Fatalf("bx logs: %+v", got)
		}
		var entries []entry
		for _, line := range strings.Split(strings.TrimSuffix(got.out, "\n"), "\n") {
			var e entry
			dec := json.NewDecoder(strings.NewReader(line))
			if err := dec.Decode(&e); err != nil || dec.More() || e.Msg == "" || e.Level == "" || e.Time == "" {
				t.Fatalf("bx logs line is not one JSON entry: %q (%v)", line, err)
			}
			entries = append(entries, e)
		}
		return entries
	}
	entries := read()
	agents := map[string]bool{}
	for _, e := range entries {
		if e.PrincipalID != "" {
			agents[e.PrincipalID] = true
		}
	}
	if len(agents) < 2 {
		t.Fatalf("bx logs shows entries from %d agents, want both reader and writer: %+v", len(agents), entries)
	}
	// Each read is logged; the next read shows it.
	reads := func(entries []entry) map[string]int {
		n := map[string]int{}
		for _, e := range entries {
			if e.Msg == "gateway_logs_read" {
				n[e.PrincipalID]++
			}
		}
		return n
	}
	if n := reads(entries); len(n) != 0 {
		t.Fatalf("the first bx logs already shows reads: %v", n)
	}
	n := reads(read())
	if len(n) != 1 {
		t.Fatalf("a later bx logs shows reads by %v, want the reader's one read", n)
	}
	var readerID string
	for id, count := range n {
		if count != 1 || !agents[id] {
			t.Fatalf("a later bx logs shows reads by %v, want one by the reader", n)
		}
		readerID = id
	}

	readOverHTTP3(t, f, writer, access == "approval")
	n = reads(read())
	if n[readerID] != 2 || len(n) != 2 {
		t.Fatalf("bx logs after the HTTP/3 reads shows reads by %v, want two by the reader and the HTTP/3 reader's", n)
	}

	if access == "approval" {
		if got := reader("intent", "rm", approvedID); got.code != 0 {
			t.Fatalf("revoke: %+v", got)
		}
		refused("after revocation")

		// Replace gateway access with approval to read only the writer's
		// events. Both the narrow scope and the old events survive a restart.
		var target string
		for _, e := range entries {
			if e.PrincipalID != "" && e.PrincipalID != readerID && e.AgentID != "" {
				target = e.AgentID
				break
			}
		}
		if target == "" {
			t.Fatal("missing writer ID")
		}
		approve(`allow() :- request("baxter.logs", "`+target+`").`, "--agent", target)
		proc.stop()
		startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
		f.wait(t)
		refused("gateway-wide after scoped approval")
		refused("for the reader after approval for another agent", "--self")
		for _, event := range read("--agent", target) {
			if event.AgentID != target {
				t.Fatalf("approved log for %q included an event for %q", target, event.AgentID)
			}
		}
		return
	}

	// No -log-dir. Restart a real gateway and check both the process
	// boundary and the attribution of a read made by the old process.
	var before entry
	for _, e := range read() {
		if e.Msg == "gateway_logs_read" && e.PrincipalID == readerID {
			before = e
			break
		}
	}
	if before.AgentID == "" {
		t.Fatal("no attributed read before restart")
	}
	proc.stop()
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)
	starts := 0
	for _, e := range read() {
		if e.Msg == "agent_listener_started" {
			starts++
		}
	}
	if starts != 2 {
		t.Fatalf("got %d gateway starts, want both sides of the restart", starts)
	}
	for _, got := range []commandResult{reader("logs", "--self"), writer("logs", "--since", "1h", "--agent", before.AgentID)} {
		if got.code != 0 || got.err != "" {
			t.Fatalf("scoped read after restart: exit %d: %s", got.code, got.err)
		}
		found := 0
		for line := range strings.Lines(got.out) {
			var e entry
			if err := json.Unmarshal([]byte(line), &e); err != nil || e.AgentID != before.AgentID {
				t.Fatalf("scoped log included %q for agent %q (%v)", e.Msg, e.AgentID, err)
			}
			if e == before {
				found++
			}
		}
		if found != 1 {
			t.Errorf("found the pre-restart read %d times, want once", found)
		}
	}
}

const logsPolicy = `allow() :- request("baxter.logs").`

// readOverHTTP3 enrolls a third agent outside gw, gives it gateway:logs and
// reads the log over HTTP/3: in full, then ending the stream early many
// times. Baxter must stay up and keep serving gw.
func readOverHTTP3(t *testing.T, f lifecycle, alive func(args ...string) commandResult, needsReview bool) {
	t.Helper()
	_, cert := f.enroll(t, f.agent(t, nil), enrolled.Token)
	client := f.agent(t, cert)
	client.Timeout = time.Minute

	var sub struct {
		RequestID string `json:"request_id"`
		Status    string `json:"status"`
	}
	if needsReview {
		f.expect(t, client, "/gw/v1/intents", "", map[string]string{"policy": logsPolicy}, http.StatusOK, &sub)
		if sub.Status != "pending" {
			t.Fatal(sub.Status)
		}
		ui := f.pki.httpClient(t, "localhost")
		ui.Jar, _ = cookiejar.New(nil)
		submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/", "/login"), http.StatusOK)
		form := loadForm(t, ui, f.uiOrigin+"/approve/"+sub.RequestID, "/approve/"+sub.RequestID+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm the HTTP/3 reader's grant")
		}
	}

	// Enough authenticated traffic that a logs transfer is still in
	// flight when the client ends it.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, f.agentOrigin+"/gw/v1/capabilities", nil)
				if resp, err := client.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}
		}()
	}
	wg.Wait()

	get := func() *http.Response {
		t.Helper()
		// The identity has one transfer at a time; one this client just
		// abandoned may still be ending.
		var resp *http.Response
		for deadline := time.Now().Add(10 * time.Second); ; {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, f.agentOrigin+"/gw/v1/logs", nil)
			var err error
			resp, err = client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusTooManyRequests || time.Now().After(deadline) {
				break
			}
			resp.Body.Close()
			time.Sleep(10 * time.Millisecond)
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 3 {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("logs over HTTP/3 = %s %d: %.300s", resp.Proto, resp.StatusCode, body)
		}
		return resp
	}
	full := get()
	body, err := io.ReadAll(full.Body)
	full.Body.Close()
	if err != nil || full.ContentLength >= 0 || !bytes.Contains(body, []byte(`"msg":"gateway_logs_read"`)) || !bytes.HasSuffix(body, []byte("\n")) {
		t.Fatalf("streamed logs over HTTP/3: %d bytes, Content-Length %d, %v", len(body), full.ContentLength, err)
	}
	for i := range 100 {
		resp := get()
		_, _ = io.ReadFull(resp.Body, make([]byte, 1+i*512))
		resp.Body.Close()
	}
	// Baxter is still up and serving.
	time.Sleep(200 * time.Millisecond)
	if got := alive("status"); got.code != 0 {
		t.Fatalf("bx status after HTTP/3 logs reads: %+v", got)
	}
}
