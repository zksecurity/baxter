//go:build e2e && linux

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/mcpserver"
)

// TestIntegrationRealMCPClients gives the installed clients a disposable home,
// an enrolled bx and a real gateway. The only model is a loopback fixture.
func TestIntegrationRealMCPClients(t *testing.T) {
	codex, claude := os.Getenv("BAXTER_TEST_CODEX"), os.Getenv("BAXTER_TEST_CLAUDE")
	if codex == "" && claude == "" {
		t.Skip("set BAXTER_TEST_CODEX or BAXTER_TEST_CLAUDE to an installed executable")
	}
	root := t.TempDir()
	bx, server := buildRunGW(t, root), buildGatewayBinary(t)
	pki := newE2EPKI(t, root)
	f := newLifecycle(t, pki)
	modern, legacy := mcpserver.New(t), mcpserver.New(t)
	legacy.Legacy, legacy.Sessions, legacy.SSE = "2025-11-25", true, true

	policy := `allow() :- request("mcp.list", _).
allow() :- request("mcp.call", _, "search_issues"), mcp_string("/query", "permitted"), !other().
other() :- mcp_arg(Path, _), Path != "/query".`
	plain := f.yaml(integrationIssuer(t, pki), "gateway-enrollment", "groups", "owner", policy, enrolled.Namespace(t, time.Now()), enrolled.Token, "") + "\nmcp:\n"
	sources := map[string]*mcpserver.Server{"modern": modern, "legacy": legacy}
	for _, name := range []string{"modern", "legacy"} {
		s := sources[name]
		plain += fmt.Sprintf("  %s:\n    url: %q\n    ca: %q\n    token: %q\n    tools: [search_issues]\n", name, s.URL, s.CA, s.Token)
	}
	key := agekey.NewX25519(t)
	recipients := []string{key.Recipient().String()}
	keyFile, cfg := filepath.Join(root, "identity.age"), filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, keyFile, []byte(key.String()+"\n"))
	enrolled.WritePrivateFile(t, cfg, encryptSOPSConfig(t, []byte(plain), recipients, nil))
	gateway := startGatewayProcess(t, server, f, cfg, recipients, keyFile)
	f.wait(t)

	for _, client := range []struct {
		name, exe string
		try       func(*testing.T, *exec.Cmd, string, string)
	}{{"codex", codex, exerciseCodexMCP}, {"claude", claude, exerciseClaudeMCP}} {
		if client.exe == "" {
			continue
		}
		if !filepath.IsAbs(client.exe) {
			t.Fatalf("%s needs an absolute path", client.name)
		}
		for name, upstream := range sources {
			t.Run(client.name+"/"+name, func(t *testing.T) {
				work := t.TempDir()
				if err := os.Mkdir(filepath.Join(work, ".git"), 0o700); err != nil {
					t.Fatal(err)
				}
				env := runTestEnv(work, f)
				if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), bx, "init"); got.code != 0 {
					t.Fatalf("bx init: %s", got.err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				cmd := exec.CommandContext(ctx, client.exe)
				cmd.Dir = work
				cmd.Env = append(env, "TMPDIR="+work, "PATH=/usr/local/bin:/usr/bin:/bin", "DO_NOT_TRACK=1", "NO_COLOR=1",
					"HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1", "NO_PROXY=127.0.0.1,localhost")
				before := len(upstream.Calls("tools/call"))
				client.try(t, cmd, bx, name)
				calls := upstream.Calls("tools/call")[before:]
				if len(calls) != 1 || calls[0].Params["name"] != "search_issues" || !strings.Contains(calls[0].Body, `"query":"permitted"`) {
					t.Fatalf("wanted only the permitted call upstream, received %d calls", len(calls))
				}
				if upstream.OpenSessions() != 0 {
					t.Error("an upstream session was left open")
				}
			})
		}
	}
	gateway.stop()
	if strings.Contains(gateway.logs.String(), mcpserver.Token) {
		t.Error("the MCP credential appeared in the log")
	}
}

// Codex exposes MCP tool calls over the app-server protocol, without a model.
func exerciseCodexMCP(t *testing.T, cmd *exec.Cmd, bx, name string) {
	dir := filepath.Join(cmd.Dir, ".codex")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`[analytics]
enabled = false
[feedback]
enabled = false
[mcp_servers.tracker]
command = %q
args = ["mcp", %q]
env_vars = ["BX_ORIGIN", "BX_SERVER_CERT", "BX_CEILING_DIRECTORIES"]
`, bx, name)
	enrolled.WritePrivateFile(t, filepath.Join(dir, "config.toml"), []byte(config))
	cmd.Env = append(cmd.Env, "CODEX_HOME="+dir, "OPENAI_BASE_URL=http://127.0.0.1:1/v1")
	cmd.Args = append(cmd.Args, "app-server", "--stdio")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	enc, dec := json.NewEncoder(in), json.NewDecoder(out)
	type obj = map[string]any
	request := func(id int, method string, params obj) obj {
		t.Helper()
		msg := obj{"method": method, "params": params}
		if id != 0 {
			msg["id"] = id
		}
		if err := enc.Encode(msg); err != nil {
			t.Fatal(err)
		}
		if id == 0 {
			return nil
		}
		for {
			var response struct {
				ID     int
				Result obj
				Error  json.RawMessage
			}
			if err := dec.Decode(&response); err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			if response.ID != id {
				continue
			}
			if response.Error != nil || response.Result == nil {
				t.Fatalf("Codex refused %s", method)
			}
			return response.Result
		}
	}
	request(1, "initialize", obj{"clientInfo": obj{"name": "baxter_test", "version": "1"}, "capabilities": obj{"experimentalApi": true}})
	request(0, "initialized", obj{})
	started := request(2, "thread/start", obj{"ephemeral": true, "cwd": cmd.Dir, "sandbox": "read-only", "approvalPolicy": "never"})
	thread, _ := started["thread"].(obj)
	id, _ := thread["id"].(string)
	if id == "" {
		t.Fatal("no Codex thread")
	}
	status := request(3, "mcpServerStatus/list", obj{"threadId": id, "serverName": "tracker", "detail": "toolsAndAuthOnly"})
	known, _ := json.Marshal(status)
	if !bytes.Contains(known, []byte("search_issues")) || bytes.Contains(known, []byte("delete_project")) {
		t.Fatal("unexpected MCP catalog")
	}
	for i, query := range []string{"permitted", "forbidden"} {
		result := request(4+i, "mcpServer/tool/call", obj{"threadId": id, "server": "tracker", "tool": "search_issues", "arguments": obj{"query": query}})
		content, _ := json.Marshal(result["content"])
		failed, _ := result["isError"].(bool)
		if failed != (i == 1) || (i == 0 && !bytes.Contains(content, []byte(query))) {
			t.Errorf("unexpected Codex result for %q", query)
		}
	}
}

// Ask Claude Code to use just this MCP tool. The fake model verifies both
// tool results and has no access to the gateway's credential.
func exerciseClaudeMCP(t *testing.T, cmd *exec.Cmd, bx, name string) {
	const tool = "mcp__tracker__search_issues"
	type obj = map[string]any
	var turns atomic.Int32
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Model    string
			Tools    []struct{ Name string }
			Messages []struct{ Content json.RawMessage }
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Messages) == 0 {
			w.WriteHeader(400)
			return
		}
		i := turns.Add(1) - 1
		// The client can add its own tools alongside the MCP catalog.
		var names []string
		for _, entry := range req.Tools {
			if strings.HasPrefix(entry.Name, "mcp__tracker__") {
				names = append(names, entry.Name)
			}
		}
		if len(names) != 1 || names[0] != tool || i > 2 {
			t.Errorf("unexpected tracker tools at turn %d: %v", i, names)
			w.WriteHeader(400)
			return
		}
		if i > 0 {
			var result []struct {
				Type    string
				Failed  bool `json:"is_error"`
				Content json.RawMessage
			}
			if json.Unmarshal(req.Messages[len(req.Messages)-1].Content, &result) != nil || len(result) == 0 || result[0].Type != "tool_result" ||
				result[0].Failed != (i == 2) || i == 1 && !bytes.Contains(result[0].Content, []byte("permitted")) {
				t.Errorf("wrong MCP response at turn %d", i)
			}
		}
		block, delta, reason := obj{"type": "text", "text": ""}, obj{"type": "text_delta", "text": "Done checking the fixture."}, "end_turn"
		if i < 2 {
			block = obj{"type": "tool_use", "id": fmt.Sprintf("toolu_test%d", i), "name": tool, "input": obj{}}
			delta = obj{"type": "input_json_delta", "partial_json": fmt.Sprintf(`{"query":%q}`, []string{"permitted", "forbidden"}[i])}
			reason = "tool_use"
		}
		msg := obj{"type": "message", "id": fmt.Sprintf("msg_test%d", i), "role": "assistant", "model": req.Model, "content": []obj{}, "usage": obj{"input_tokens": 42, "output_tokens": 1}}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, e := range []obj{
			{"type": "message_start", "message": msg},
			{"type": "content_block_start", "index": 0, "content_block": block},
			{"type": "content_block_delta", "index": 0, "delta": delta},
			{"type": "content_block_stop", "index": 0},
			{"type": "message_delta", "delta": obj{"stop_reason": reason, "stop_sequence": nil}, "usage": obj{"output_tokens": 7}},
			{"type": "message_stop"},
		} {
			data, _ := json.Marshal(e)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e["type"], data)
		}
	}))
	defer fixture.Close()
	// A successful stdio handshake alone doesn't mean bx can see the gateway.
	// Use only the public connection settings of this disposable enrollment.
	env := obj{}
	for _, entry := range cmd.Env {
		key, value, _ := strings.Cut(entry, "=")
		switch key {
		case "BX_ORIGIN", "BX_SERVER_CERT", "BX_CEILING_DIRECTORIES":
			env[key] = value
		}
	}
	config, _ := json.Marshal(obj{"mcpServers": obj{"tracker": obj{
		"type": "stdio", "command": bx, "args": []string{"mcp", name}, "env": env,
	}}})
	cmd.Env = append(cmd.Env, "CLAUDE_CONFIG_DIR="+filepath.Join(cmd.Dir, ".claude"), "ANTHROPIC_API_KEY=fixture", "ANTHROPIC_BASE_URL="+fixture.URL,
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "DISABLE_AUTOUPDATER=1")
	cmd.Args = append(cmd.Args, "-p", "--model", "claude-sonnet-4-6", "--output-format", "json", "--strict-mcp-config", "--mcp-config", string(config), "--tools", "", "--allowedTools", tool, "--max-turns", "4")
	cmd.Stdin = strings.NewReader("Check the fixture.")
	out, err := cmd.Output()
	if err != nil || turns.Load() != 3 || !bytes.Contains(out, []byte("Done checking the fixture.")) {
		t.Errorf("Claude Code: %v after %d requests", err, turns.Load())
	}
}
