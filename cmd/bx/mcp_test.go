package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/agenthttp"
	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcppolicy"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/mcpserver"
	"github.com/zksecurity/baxter/internal/testfixture/quictest"
	"github.com/zksecurity/baxter/internal/tlsutil"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// mcpProcess is one "bx mcp" that a client started.
type mcpProcess struct {
	t      *testing.T
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	seen   *lockedBuffer // all output
	stderr *lockedBuffer
}

func (p *mcpProcess) ask(line string) map[string]any {
	p.t.Helper()
	if _, err := io.WriteString(p.in, line+"\n"); err != nil {
		p.t.Fatal(err)
	}
	got, err := p.out.ReadString('\n')
	var m map[string]any
	if err != nil || json.Unmarshal([]byte(got), &m) != nil {
		p.t.Fatalf("%q %v, stderr %s", got, err, p.stderr)
	}
	return m
}

func (p *mcpProcess) call(id, tool, arguments string) (text string, failed bool) {
	p.t.Helper()
	m := p.ask(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments +
		`,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"threadId":"client-only-value"}}}`)
	result, _ := m["result"].(map[string]any)
	content, _ := result["content"].([]any)
	if len(content) == 0 {
		p.t.Fatalf("%v", m)
	}
	text, _ = content[0].(map[string]any)["text"].(string)
	failed, _ = result["isError"].(bool)
	return text, failed
}

// The whole way: a client starts the bx binary, which reaches a gateway over QUIC with its
// enrollment, which reaches two MCP servers with the credentials that only it has.
func TestMCPEndToEnd(t *testing.T) {
	root := t.TempDir()
	bx := buildAWSFixtureGW(t, root)
	modern, old := mcpserver.New(t), mcpserver.New(t)
	modern.SSE = true
	started, stopped := make(chan struct{}), make(chan struct{})
	modern.Handle = func(_ http.ResponseWriter, r *http.Request, c mcpserver.Call, _ json.RawMessage) bool {
		if c.Method != "tools/call" || !strings.Contains(c.Body, "never ends") {
			return false
		}
		close(started)
		<-r.Context().Done()
		close(stopped)
		return true
	}
	old.Legacy, old.Sessions, old.Token = "2025-06-18", true, "wiki-credential-0123456789"

	const token = enrolled.Token
	cfg := &config.Config{
		Database:      enrolled.Database(),
		Instance:      "mcp-e2e",
		Owner:         "alice",
		AgentIdentity: enrolled.Namespace(t, time.Now()),
		Clients: map[string]config.ClientConfig{"agents": {TokenHash: config.HashClientToken(token), Policy: `
allow() :- request("mcp.list", "tracker").
allow() :- request("mcp.call", "tracker", "create_issue"), mcp_string("/project", "web"), !other().
other() :- mcp_arg(P, _), P != "/project", P != "/title".
allow() :- request("mcp.list", "wiki").
allow() :- request("mcp.call", "wiki", "search_issues").`}},
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		MCP: map[string]mcppolicy.ServerConfig{
			"tracker": {URL: modern.URL, CA: modern.CA, Token: secret.New(modern.Token), Tools: []string{"search_issues", "create_issue"}},
			"wiki":    {URL: old.URL, CA: old.CA, Token: secret.New(old.Token), Tools: []string{"search_issues"}},
		},
	}
	if err := mcppolicy.Validate(cfg.MCP); err != nil {
		t.Fatal(err)
	}
	var log lockedBuffer
	audit := auditlog.New(&log, 200)
	m, err := credservice.NewUnlocked(cfg, audit)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	socket := quictest.Listen(t)
	cert, pin := quictest.Certificate(t)
	serverTLS, err := tlsutil.AgentServerConfig(cert, m.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	handler := agenthttp.New(m, audit)
	defer handler.CloseIdleConnections()
	quictest.Serve(t, socket, serverTLS, handler, nil)
	pinPath := filepath.Join(root, "server.pem")
	if err := os.WriteFile(pinPath, pin, 0o600); err != nil {
		t.Fatal(err)
	}

	var all []*mcpProcess
	start := func(dir, server string) *mcpProcess {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := &mcpProcess{t: t, seen: &lockedBuffer{}, stderr: &lockedBuffer{}}
		p.cmd = exec.CommandContext(t.Context(), bx, "mcp", server)
		p.cmd.Dir = dir
		p.cmd.Env = withGWDir(append(awsFixtureEnv(dir, "/usr/bin:/bin"),
			gwclient.EnvOrigin+"=https://"+socket.LocalAddr().String(), gwclient.EnvServerCert+"="+pinPath, gwclient.EnvClientToken+"="+token), dir)
		p.cmd.Stderr = p.stderr
		if p.in, err = p.cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
		out, err := p.cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		p.out = bufio.NewReader(io.TeeReader(out, p.seen))
		if err := p.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		all = append(all, p)
		return p
	}

	tracker := start(filepath.Join(root, "a"), "tracker")
	// Starting a client reaches nothing.
	hello := tracker.ask(`{"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"claude-code","version":"2.1.358"}},"jsonrpc":"2.0","id":0}`)
	if hello["result"].(map[string]any)["protocolVersion"] != "2025-11-25" || strings.Contains(log.String(), "agent_control") {
		t.Errorf("%v\n%s", hello, &log)
	}
	if _, err := io.WriteString(tracker.in, `{"method":"notifications/initialized","jsonrpc":"2.0"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	list, _ := json.Marshal(tracker.ask(`{"method":"tools/list","jsonrpc":"2.0","id":1}`))
	if !strings.Contains(string(list), "create_issue") || strings.Contains(string(list), "delete_project") {
		t.Errorf("%s", list)
	}
	if text, failed := tracker.call("2", "create_issue", `{"title":"t","project":"web"}`); failed || text != `create_issue ran with {"project":"web","title":"t"}` {
		t.Errorf("%q", text)
	}
	for name, arguments := range map[string]string{
		"create_issue":   `{"project":"ops"}`,
		"create_issue ":  `{"project":"web"}`,
		"search_issues":  `{"query":"x"}`,
		"delete_project": `{"project":"web"}`,
	} {
		if text, failed := tracker.call("3", name, arguments); !failed || !strings.Contains(text, "Baxter error") {
			t.Errorf("%s %s: %q", name, arguments, text)
		}
	}
	if text, failed := tracker.call("4", "create_issue", `{"project":"web","notify":true}`); !failed || !strings.Contains(text, "access denied") {
		t.Errorf("an argument that the policy does not name: %q", text)
	}

	// The client gives up, and the server notices. The next answer is not for that call.
	if _, err := io.WriteString(tracker.in, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"create_issue","arguments":{"project":"web","title":"never ends"}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	<-started
	if _, err := io.WriteString(tracker.in, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":8}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the server still runs a cancelled call")
	}
	if got := tracker.ask(`{"jsonrpc":"2.0","id":9,"method":"ping"}`); got["id"] != 9.0 {
		t.Errorf("%v", got)
	}

	// The same agent and another one on the older server, which has a session for each use.
	for i, dir := range []string{"a", "b"} {
		wiki := start(filepath.Join(root, dir), "wiki")
		if text, failed := wiki.call("5", "search_issues", `{"query":"x"}`); failed || text != `search_issues ran with {"query":"x"}` {
			t.Errorf("wiki %d: %q", i, text)
		}
		if text, failed := wiki.call("6", "create_issue", `{"project":"web"}`); !failed {
			t.Errorf("wiki %d: %q", i, text)
		}
	}
	none := start(filepath.Join(root, "a"), "nothing")
	if text, failed := none.call("7", "a", `{}`); !failed || !strings.Contains(text, "access denied") {
		t.Errorf("%q", text)
	}

	for _, p := range all {
		p.in.Close()
		_, _ = io.Copy(io.Discard, p.out)
		if err := p.cmd.Wait(); err != nil {
			t.Errorf("%v, stderr %s", err, p.stderr)
		}
	}

	if n := len(modern.Calls("tools/call")); n != 2 {
		t.Errorf("%d calls reached the tracker, want only the two allowed ones", n)
	}
	sessions := map[string]bool{}
	for _, call := range old.Calls("tools/call") {
		sessions[call.Session] = true
	}
	if len(sessions) != 2 || old.OpenSessions() != 0 {
		t.Errorf("%d sessions, %d still open", len(sessions), old.OpenSessions())
	}
	for _, s := range []*mcpserver.Server{modern, old} {
		for _, call := range s.Calls("") {
			raw, _ := json.Marshal(call)
			for _, private := range []string{"client-only-value", "claude-code", "gwc_", "agents"} {
				if strings.Contains(string(raw), private) {
					t.Errorf("the server got %s: %s", private, raw)
				}
			}
		}
	}
	// Neither the credentials nor the addresses reach the agent, its files or the log.
	places := map[string]string{"the log": log.String()}
	for i, p := range all {
		places["output "+string(rune('0'+i))] = p.seen.String() + p.stderr.String()
	}
	for _, dir := range []string{"a", "b"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				raw, _ := os.ReadFile(path)
				places[path] = string(raw)
			}
			return nil
		})
	}
	for place, text := range places {
		for _, private := range []string{modern.Token, old.Token, modern.URL, old.URL} {
			if strings.Contains(text, private) {
				t.Errorf("%s has %s", place, private)
			}
		}
	}
	if text := log.String(); !strings.Contains(text, `"target":"tracker/create_issue"`) || strings.Contains(text, `"ops"`) {
		t.Errorf("the log lacks the call or has its arguments:\n%s", text)
	}
}

func TestMCPUsage(t *testing.T) {
	for args, want := range map[string]exitCode{"mcp": exitUsage, "mcp a b": exitUsage, "mcp Bad/Name": exitUsage, "mcp --url x": exitUsage, "mcp --help": exitOK, "help mcp": exitOK} {
		var out, stderr bytes.Buffer
		code := runWithOptions(t.Context(), strings.Fields(args), cliOptions{getenv: func(string) string { return "" }, stdin: strings.NewReader(""), stdout: &out, stderr: &stderr})
		if code != want || (code == exitOK) != strings.Contains(out.String(), "Usage: bx mcp <server>") {
			t.Errorf("%s: %d %s%s", args, code, &out, &stderr)
		}
	}
}
