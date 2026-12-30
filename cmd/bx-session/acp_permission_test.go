//go:build linux

package main

import (
	"os"
	"strings"
	"sync"
	"testing"
)

const (
	acpAsk    = `{"jsonrpc":"2.0","id":"p","method":"session/request_permission","params":{"sessionId":"a/b","toolCall":{"toolCallId":"c","title":"Run tests"},"options":[{"optionId":"remember","kind":"allow_always","name":"Always allow"},{"optionId":"ok","kind":"allow_once","name":"Allow once"},{"optionId":"no","kind":"reject_once","name":"Decline"}]}}`
	acpCancel = `{"jsonrpc":"2.0","id":"p","result":{"outcome":{"outcome":"cancelled"}}}`
)

func TestACPPermission(t *testing.T) {
	a := promptACP(t)
	s, d, screen := newTestSession(t)
	s.driver = a
	// An update supplies the arguments, then the agent asks by ID alone.
	receiveACP(t, a, `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"a/b","update":{"sessionUpdate":"tool_call","toolCallId":"c","kind":"execute","title":"Run tests"}}}`)
	receiveACP(t, a, `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"a/b","update":{"sessionUpdate":"tool_call_update","toolCallId":"c","rawInput":{"command":"go test ./..."}}}}`)
	req := strings.Replace(acpAsk, `,"title":"Run tests"`, "", 1)
	for _, e := range receiveACP(t, a, req) {
		if err := s.event(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"Run tests", "go test ./...", "Allow once", "/allow 1"} {
		if !strings.Contains(screen.String(), want) {
			t.Fatalf("missing %q: %s", want, screen)
		}
	}
	expectACP(t, a)
	if _, err := s.input(t.Context(), message{Text: "/allow 1"}); err != nil {
		t.Fatal(err)
	}
	expectACP(t, a, `{"jsonrpc":"2.0","id":"p","result":{"outcome":{"outcome":"selected","optionId":"ok"}}}`)

	receiveACP(t, a, acpMessageA)
	e := receiveACP(t, a, strings.Replace(acpAsk, `"id":"p"`, `"id":3`, 1))
	if len(e) != 2 || e[0].kind != wrote || e[0].text != "hello " || e[1].kind != asked {
		t.Fatalf("did not flush before asking: %+v", e)
	}
	if err := e[1].ask.deny(); err != nil {
		t.Fatal(err)
	}
	expectACP(t, a, `{"jsonrpc":"2.0","id":3,"result":{"outcome":{"outcome":"selected","optionId":"no"}}}`)
	if data, err := os.ReadFile(d.path); err != nil || len(data) != 0 {
		t.Fatalf("a tool approval entered the trusted journal: %s %v", data, err)
	}
}

func TestACPCancel(t *testing.T) {
	a := promptACP(t)
	q := asks(receiveACP(t, a, acpAsk))
	if len(q) != 1 {
		t.Fatal("no question")
	}
	if a.send("queued") != nil || a.interrupt() != nil || a.interrupt() != nil {
		t.Fatal("could not cancel")
	}
	expectACP(t, a, `{"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"a/b"}}`, acpCancel)
	if q[0].allow(nil) == nil {
		t.Fatal("answered after cancellation")
	}
	e := receiveACP(t, a, `{"jsonrpc":"2.0","id":3,"result":{"stopReason":"cancelled"}}`)
	if len(e) != 3 || e[0].kind != settled || e[1].kind != noted || e[2].kind != idle {
		t.Fatalf("did not settle interrupted turn: %+v", e)
	}
	expectACP(t, a)
	if err := a.send("next prompt"); err != nil {
		t.Fatal(err)
	}
	sent(t, a.p)
	receiveACP(t, a, strings.Replace(acpAsk, `,"title":"Run tests"`, "", 1))
	expectACP(t, a, acpCancel) // tool details from the cancelled turn must be gone
	newQuestion := asks(receiveACP(t, a, acpAsk))
	if len(newQuestion) != 1 || q[0].deny() == nil || newQuestion[0].allow(nil) != nil {
		t.Fatal("an old request interfered with a new one")
	}
	expectACP(t, a, `{"jsonrpc":"2.0","id":"p","result":{"outcome":{"outcome":"selected","optionId":"ok"}}}`)
}

func TestACPNoPersistentPermission(t *testing.T) {
	a := promptACP(t)
	for _, req := range []string{
		strings.Replace(acpAsk, "allow_once", "allow_always", 1),
		strings.Replace(acpAsk, "allow_always", "allow_once", 1),
		strings.Replace(acpAsk, "remember", "ok", 1),
		strings.Replace(acpAsk, "a/b", "other", 1),
		strings.Replace(acpAsk, "Run tests", strings.Repeat("x", 65536), 1),
	} {
		if q := asks(receiveACP(t, a, req)); len(q) > 0 {
			t.Fatal("offered an unclear or permanent permission")
		}
		expectACP(t, a, acpCancel)
	}
	q := asks(receiveACP(t, a, strings.Replace(acpAsk, "reject_once", "reject_always", 1)))
	if len(q) != 1 || q[0].deny() != nil {
		t.Fatal("could not decline")
	}
	expectACP(t, a, acpCancel)
	q = asks(receiveACP(t, a, acpAsk))
	if _, err := a.line([]byte(strings.Replace(acpAsk, `"p"`, `"\u0070"`, 1))); err == nil {
		t.Fatal("accepted the same request ID twice")
	}
	receiveACP(t, a, acpEnd)
	expectACP(t, a, acpCancel)
	if len(q) != 1 || q[0].allow(nil) == nil {
		t.Fatal("answered after the turn ended")
	}
	receiveACP(t, a, acpAsk)
	expectACP(t, a, acpCancel)
}

// The terminal and the agent's stdout are handled by different goroutines.
// Whichever gets there first, the agent must receive exactly one answer.
func TestConcurrencyACPPermissionAtTurnEnd(t *testing.T) {
	a := promptACP(t)
	q := asks(receiveACP(t, a, acpAsk))
	if len(q) != 1 {
		t.Fatal("no question")
	}
	var wg sync.WaitGroup
	wg.Go(func() { _ = q[0].allow(nil) }) // may already be settled
	wg.Go(func() {
		if err := a.interrupt(); err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		if _, err := a.line([]byte(acpEnd)); err != nil {
			t.Error(err)
		}
	})
	wg.Wait()
	out := sent(t, a.p)
	answers := 0
	for _, line := range out {
		if strings.Contains(line, `"id":"p"`) {
			answers++
		}
	}
	if answers != 1 || len(a.permissions) != 0 {
		t.Fatalf("got %d answers: %q", answers, out)
	}
}
