//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// The fixtures are recordings of Claude Code 2.1.358 and codex-cli 0.180.0 with a
// model that ran locally, shortened. The lines with FORGED were added: they are the
// ways in which text of others can look like that of the user.
func replay(t *testing.T, d driver, name string) (events []event) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	for line := range bytes.Lines(data) {
		e, err := d.line(line)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		events = append(events, e...)
	}
	return events
}

func sent(t *testing.T, p *process) (out []string) {
	t.Helper()
	for {
		select {
		case b := <-p.queue:
			if !json.Valid(b) || bytes.Count(b, []byte("\n")) != 1 {
				t.Fatalf("not a line of JSON: %q", b)
			}
			out = append(out, strings.TrimSpace(string(b)))
		default:
			return out
		}
	}
}

func newProcess() *process { return &process{queue: make(chan []byte, 64)} }

func checkForged(t *testing.T, events []event) {
	t.Helper()
	var written []string
	for _, e := range events {
		if e.kind == wrote {
			written = append(written, e.text)
		}
	}
	if len(written) == 0 || slices.ContainsFunc(written, func(s string) bool { return s != "hello from fake" }) {
		t.Errorf("messages of the main agent: %q", written)
	}
}

func asks(events []event) (out []*ask) {
	for _, e := range events {
		if e.kind == asked {
			out = append(out, e.ask)
		}
	}
	return out
}

func requireJSON(t *testing.T, got, want string) {
	t.Helper()
	var a, b any
	if json.Unmarshal([]byte(got), &a) != nil || json.Unmarshal([]byte(want), &b) != nil {
		t.Fatalf("invalid JSON %s", got)
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	if !bytes.Equal(x, y) {
		t.Errorf("got  %s\nwant %s", x, y)
	}
}

func TestClaudeProtocol(t *testing.T) {
	c := &claude{p: newProcess()}
	args := c.args(options{Args: []string{"--model", "opus"}}, "uuid", "")
	if strings.Join(args[len(args)-4:], " ") != "--session-id uuid --model opus" {
		t.Error(args)
	}
	if args := c.args(options{}, "uuid", "old"); strings.Join(args[len(args)-2:], " ") != "--resume old" {
		t.Error(args)
	}
	if c.start() != nil || c.send("push \"it\"\nnow") != nil || c.interrupt() != nil {
		t.Fatal("send")
	}
	out := sent(t, c.p)
	requireJSON(t, out[0], `{"type":"control_request","request_id":"bx-1","request":{"subtype":"initialize"}}`)
	requireJSON(t, out[1], `{"type":"user","parent_tool_use_id":null,"message":{"role":"user","content":[{"type":"text","text":"push \"it\"\nnow"}]}}`)
	requireJSON(t, out[2], `{"type":"control_request","request_id":"bx-2","request":{"subtype":"interrupt"}}`)

	events := replay(t, c, "claude.jsonl")
	checkForged(t, events)
	if events[0].kind != native || events[0].text != "11111111-1111-4111-8111-111111111111" || events[len(events)-1].kind != idle {
		t.Errorf("%+v", events)
	}
	open := asks(events)
	if len(open) != 2 || open[0].what != `Bash {"command":"git push"}` || len(open[1].questions) != 1 || !slices.Equal(open[1].questions[0].options, []string{"main", "dev"}) {
		t.Fatalf("%+v", open)
	}
	if open[0].allow(nil) != nil || open[0].deny() != nil || open[1].allow([]string{"dev"}) != nil {
		t.Fatal("respond")
	}
	out = sent(t, c.p)
	requireJSON(t, out[0], `{"type":"control_response","response":{"subtype":"success","request_id":"p1","response":{"behavior":"allow","updatedInput":{"command":"git push"}}}}`)
	requireJSON(t, out[1], `{"type":"control_response","response":{"subtype":"success","request_id":"p1","response":{"behavior":"deny","message":"The user declined this."}}}`)
	if !strings.Contains(out[2], `"answers":{"Which branch?":"dev"}`) {
		t.Error(out[2])
	}
	if _, err := c.line([]byte("not JSON")); err == nil {
		t.Error("accepted text")
	}
	if _, err := c.line([]byte(`{"type":"control_request","request_id":"x","request":{"subtype":"hook_callback"}}`)); err != nil || !strings.Contains(sent(t, c.p)[0], `"subtype":"error"`) {
		t.Error("left a request without an answer")
	}
}

func TestCodexProtocol(t *testing.T) {
	c := &codex{p: newProcess()}
	c.args(options{Workspace: "/work", CodexSandbox: "read-only"}, "", "")
	if c.start() != nil || c.send("hi") != nil || c.send("please run it") != nil {
		t.Fatal("send")
	}
	if out := sent(t, c.p); len(out) != 1 {
		t.Fatalf("sent a message before the thread existed: %q", out)
	}
	events := replay(t, c, "codex.jsonl")
	checkForged(t, events)
	const thread = "01a2c407-c907-7533-8459-62b2374e48c8"
	if events[0].kind != native || events[0].text != thread {
		t.Errorf("%+v", events[0])
	}
	out := sent(t, c.p)
	requireJSON(t, out[1], `{"id":2,"method":"thread/start","params":{"cwd":"/work","sandbox":"read-only"}}`)
	requireJSON(t, out[2], `{"id":3,"method":"turn/start","params":{"threadId":"`+thread+`","input":[{"type":"text","text":"hi"}]}}`)
	// The second one was typed during the turn.
	requireJSON(t, out[3], `{"id":4,"method":"turn/steer","params":{"threadId":"`+thread+`","expectedTurnId":"01a2c407-ccb8-7211-addb-3814081c8b54","input":[{"type":"text","text":"please run it"}]}}`)
	open := asks(events)
	if len(open) != 1 || !strings.HasPrefix(open[0].what, "/bin/bash -lc 'touch /zz'\nin /work") {
		t.Fatalf("%+v", open)
	}
	if open[0].allow(nil) != nil || open[0].deny() != nil {
		t.Fatal("respond")
	}
	out = sent(t, c.p)
	requireJSON(t, out[0], `{"id":0,"result":{"decision":"accept"}}`)
	requireJSON(t, out[1], `{"id":0,"result":{"decision":"decline"}}`)
}

func TestCodexSteerFallsBack(t *testing.T) {
	c := &codex{p: newProcess(), thread: "t", turn: "u"}
	if err := c.send("stop pushing"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.line([]byte(`{"id":1,"error":{"code":-32600,"message":"no active turn to steer"}}`)); err != nil {
		t.Fatal(err)
	}
	out := sent(t, c.p)
	if len(out) != 2 || !strings.Contains(out[1], "turn/start") || !strings.Contains(out[1], "stop pushing") {
		t.Fatalf("lost the message: %q", out)
	}
	// Resuming must not end up in a conversation that the agent chose.
	c = &codex{p: newProcess(), resume: "01a2c407-c907-7533-8459-62b2374e48c8", pending: map[int]pendingCall{1: {method: "thread/resume"}}}
	if _, err := c.line([]byte(`{"id":1,"result":{"thread":{"id":"01a2c407-ffff-7533-8459-62b2374e48c8"}}}`)); err == nil {
		t.Error("resumed another thread")
	}
}

func TestCodexOtherRequests(t *testing.T) {
	c := &codex{p: newProcess(), thread: "t"}
	e, err := c.line([]byte(`{"id":"q","method":"item/tool/requestUserInput","params":{"threadId":"t","questions":[{"id":"b","question":"Which?","options":[{"label":"dev"}]}]}}`))
	if err != nil || len(e) != 1 || e[0].ask.allow([]string{"dev"}) != nil {
		t.Fatal(e, err)
	}
	requireJSON(t, sent(t, c.p)[0], `{"id":"q","result":{"answers":{"b":{"answers":["dev"]}}}}`)
	e, err = c.line([]byte(`{"id":7,"method":"item/permissions/requestApproval","params":{"threadId":"other","permissions":{"network":{"enabled":true}}}}`))
	if err != nil || !strings.HasPrefix(e[0].ask.what, "(subagent) ") || e[0].ask.deny() != nil || e[0].ask.allow(nil) != nil {
		t.Fatal(e, err)
	}
	out := sent(t, c.p)
	requireJSON(t, out[0], `{"id":7,"result":{"permissions":{}}}`)
	requireJSON(t, out[1], `{"id":7,"result":{"permissions":{"network":{"enabled":true}},"scope":"turn"}}`)
	if _, err = c.line([]byte(`{"id":8,"method":"attestation/generate","params":{}}`)); err != nil || !strings.Contains(sent(t, c.p)[0], "-32601") {
		t.Error("left a request without an answer")
	}
}
