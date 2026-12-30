//go:build linux

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/buildinfo"
)

func TestACPCommand(t *testing.T) {
	parse := func(args ...string) (options, error) {
		fs := flag.NewFlagSet("acp", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		return startOptions(fs, "acp", args)
	}
	for _, args := range [][]string{nil, {"--"}, {"--", ""}, {"--", "X=command"}, {"--", "-S"}, {"--codex-sandbox", "mode", "--", "foo"}} {
		if _, err := parse(args...); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	o, err := parse("--ssh", "box", "--workspace", "/work", "--", "./some agent", "acp", "--version", "a 'b'")
	if err != nil || o.Program != "./some agent" || !slices.Equal(o.Args, []string{"acp", "--version", "a 'b'"}) {
		t.Fatalf("remote options %+v, %v", o, err)
	}
	a := &acp{}
	if got := a.args(o, "not-for-the-agent", "opaque id"); !slices.Equal(got, o.Args) || a.cwd != "/work" || a.resume != "opaque id" {
		t.Fatalf("changed agent arguments: %q", got)
	}
	o, err = parse("--", "./bin/tool", "--acp", "--stdio")
	path, _ := filepath.Abs("bin/tool")
	if err != nil || o.Program != path || !slices.Equal(o.Args, []string{"--acp", "--stdio"}) {
		t.Fatalf("local options %+v, %v", o, err)
	}
}

func receiveACP(t *testing.T, a *acp, msg string) []event {
	t.Helper()
	events, err := a.line([]byte(msg))
	if err != nil {
		t.Fatalf("receiving %s: %v", msg, err)
	}
	return events
}

func expectACP(t *testing.T, a *acp, want ...string) {
	t.Helper()
	got := sent(t, a.p)
	if len(got) != len(want) {
		t.Fatalf("sent %q, want %q", got, want)
	}
	for i := range want {
		requireJSON(t, got[i], want[i])
	}
}

func startACP(t *testing.T, resume string) *acp {
	t.Helper()
	a := &acp{p: newProcess()}
	a.args(options{Workspace: "/project"}, "unused", resume)
	if err := a.start(); err != nil {
		t.Fatal(err)
	}
	expectACP(t, a, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{},"clientInfo":{"name":"bx-session","version":%q}}}`, buildinfo.Version))
	return a
}

const (
	acpHello    = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}`
	acpNew      = `{"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"/project","mcpServers":[]}}`
	acpOpened   = `{"jsonrpc":"2.0","id":2,"result":{"sessionId":"a/b"}}`
	acpEnd      = `{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}`
	acpMessageA = `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"a/b","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"hello "}}}}`
)

func promptACP(t *testing.T) *acp {
	t.Helper()
	a := startACP(t, "")
	receiveACP(t, a, acpHello)
	expectACP(t, a, acpNew)
	if e := receiveACP(t, a, acpOpened); len(e) != 1 || e[0].kind != native || e[0].text != "a/b" {
		t.Fatalf("native ID %+v", e)
	}
	if err := a.send("push \"it\"\nnow"); err != nil {
		t.Fatal(err)
	}
	expectACP(t, a, `{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"a/b","prompt":[{"type":"text","text":"push \"it\"\nnow"}]}}`)
	return a
}

func TestACPPrompt(t *testing.T) {
	a := promptACP(t)
	for _, change := range [][2]string{
		{"agent_message_chunk", "user_message_chunk"}, {"agent_message_chunk", "agent_thought_chunk"},
		{"agent_message_chunk", "unknown_update"}, {"a/b", "other"}, {`"type":"text"`, `"type":"resource"`},
	} {
		if got := receiveACP(t, a, strings.Replace(acpMessageA, change[0], change[1], 1)); len(got) != 0 {
			t.Errorf("accepted %q: %+v", change[1], got)
		}
	}
	receiveACP(t, a, acpMessageA)
	receiveACP(t, a, strings.Replace(acpMessageA, "hello ", "from fake", 1))
	// The next prompt must wait, but the withdrawal is already in the journal.
	s, d, _ := newTestSession(t)
	s.driver = a
	if _, err := s.input(t.Context(), message{Text: "stop pushing"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(d.path)
	if err != nil || !strings.Contains(string(data), `"author":"user","text":"stop pushing"`) {
		t.Fatalf("missing withdrawal during a busy turn: %s %v", data, err)
	}
	expectACP(t, a)
	if e := receiveACP(t, a, acpEnd); len(e) != 1 || e[0].kind != wrote || e[0].text != "hello from fake" {
		t.Fatalf("expected one agent message: %+v", e)
	}
	expectACP(t, a, `{"jsonrpc":"2.0","id":4,"method":"session/prompt","params":{"sessionId":"a/b","prompt":[{"type":"text","text":"stop pushing"}]}}`)
	e := receiveACP(t, a, `{"jsonrpc":"2.0","id":4,"error":{"code":-32603,"message":"try again"}}`)
	if len(e) != 2 || e[0].kind != noted || !strings.Contains(e[0].text, "try again") || e[1].kind != idle {
		t.Fatalf("prompt error: %+v", e)
	}
}

func TestACPResume(t *testing.T) {
	for method, capabilities := range map[string]string{
		"session/resume": `{"loadSession":true,"sessionCapabilities":{"resume":{}}}`,
		"session/load":   `{"loadSession":true}`,
	} {
		a := startACP(t, "a/b")
		receiveACP(t, a, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":%s}}`, capabilities))
		expectACP(t, a, fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":%q,"params":{"cwd":"/project","mcpServers":[],"sessionId":"a/b"}}`, method))
		for _, kind := range []string{"agent_message_chunk", "user_message_chunk", "tool_call"} {
			if e := receiveACP(t, a, strings.Replace(acpMessageA, "agent_message_chunk", kind, 1)); len(e) != 0 {
				t.Fatalf("used a replay of %s: %+v", kind, e)
			}
		}
		if e := receiveACP(t, a, `{"jsonrpc":"2.0","id":2,"result":{}}`); len(e) != 1 || e[0].kind != native || e[0].text != "a/b" {
			t.Fatalf("resumed session: %+v", e)
		}
		if err := a.send("continue"); err != nil {
			t.Fatal(err)
		}
		if e := receiveACP(t, a, acpEnd); len(e) != 1 || e[0].kind != idle {
			t.Fatalf("buffered replay leaked: %+v", e)
		}
	}
}

func TestACPRejectsBadStart(t *testing.T) {
	for _, tc := range []struct{ resume, hello, response, problem string }{
		{"", "", "a plain text banner", "JSON-RPC"},
		{"", "", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":2}}`, "version 1"},
		{"", "", `{"jsonrpc":"2.0","id":1,"id":2,"result":{"protocolVersion":1}}`, "JSON-RPC"},
		{"", "", `{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":1}}`, "unexpected"},
		{"", "", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1},"error":{"code":-32000}}`, "exactly one"},
		{"", acpHello, `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"login"}}`, "Sign in"},
		{"", acpHello, `{"jsonrpc":"2.0","id":2,"result":{}}`, "session ID"},
		{"old", "", acpHello, "cannot resume"},
		{"old", `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}`, acpOpened, "another session"},
	} {
		a := startACP(t, tc.resume)
		if tc.hello != "" {
			receiveACP(t, a, tc.hello)
			sent(t, a.p)
		}
		if e, err := a.line([]byte(tc.response)); len(e) != 0 || err == nil || !strings.Contains(err.Error(), tc.problem) {
			t.Errorf("%s: events %+v, error %v (want %q)", tc.response, e, err, tc.problem)
		}
		expectACP(t, a)
	}
}

func TestACPRefusesClientTools(t *testing.T) {
	a := promptACP(t)
	for _, method := range []string{"fs/read_text_file", "fs/write_text_file", "terminal/create", "_extension"} {
		e := receiveACP(t, a, fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"id":3,"params":{"sessionId":"a/b","path":"/etc/hosts"}}`, method))
		if len(e) != 0 {
			t.Fatalf("unexpected event: %+v", e)
		}
		expectACP(t, a, `{"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"method not supported by bx-session"}}`)
	}
	// The same ID in the other direction must still finish our prompt.
	if e := receiveACP(t, a, acpEnd); len(e) != 1 || e[0].kind != idle {
		t.Fatalf("lost pending prompt: %+v", e)
	}
}
