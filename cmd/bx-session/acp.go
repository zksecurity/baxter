//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/zksecurity/baxter/internal/buildinfo"
	"github.com/zksecurity/baxter/internal/strictjson"
)

// acp is an Agent Client Protocol v1 client over the program's pipes.
// https://agentclientprotocol.com/protocol/v1/overview
// The agent owns its opaque session ID. It never names a Baxter enrollment.
type acp struct {
	p           *process
	cwd, resume string

	mu          sync.Mutex
	id          int // one outstanding client request, including at most one prompt
	pending     string
	session     string
	waiting     []string
	cancelling  bool
	text        strings.Builder
	tools       map[string]acpTool
	permissions map[string]*acpPermission
}

func (a *acp) args(o options, _, resume string) []string {
	a.cwd, a.resume = o.Workspace, resume
	return o.Args
}

// call holds a.mu. A request from the agent can use the same numeric ID
// without interfering with our own request.
func (a *acp) call(method string, params any) error {
	if a.pending != "" {
		return errors.New("already waiting for an ACP response")
	}
	a.id++
	if err := a.p.write(map[string]any{"jsonrpc": "2.0", "id": a.id, "method": method, "params": params}); err != nil {
		return err
	}
	a.pending = method
	return nil
}

func (a *acp) start() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	// In particular, never offer to run commands or read files on the
	// operator's side of the sandbox.
	return a.call("initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": struct{}{},
		"clientInfo":         map[string]string{"name": "bx-session", "version": buildinfo.Version},
	})
}

func (a *acp) send(text string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	// The journal already has this instruction, including any withdrawal.
	// ACP sends the next prompt only after the current turn has finished.
	a.waiting = append(a.waiting, text)
	return a.flush()
}

func (a *acp) flush() error {
	if a.session == "" || a.pending != "" || len(a.waiting) == 0 {
		return nil
	}
	text := a.waiting[0]
	a.waiting[0] = ""
	a.waiting = a.waiting[1:]
	return a.call("session/prompt", map[string]any{
		"sessionId": a.session,
		"prompt":    []map[string]string{{"type": "text", "text": text}},
	})
}

func (a *acp) interrupt() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.waiting = nil
	if a.pending != "session/prompt" || a.cancelling {
		return nil
	}
	a.cancelling = true
	if err := a.p.write(map[string]any{"jsonrpc": "2.0", "method": "session/cancel", "params": map[string]string{"sessionId": a.session}}); err != nil {
		return err
	}
	for _, req := range a.permissions {
		if err := a.decide(req.id, ""); err != nil {
			return err
		}
	}
	return nil
}

type acpMessage struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (a *acp) line(data []byte) ([]event, error) {
	var m acpMessage
	if strictjson.Unmarshal(data, &m) != nil || m.Version != "2.0" {
		return nil, errors.New("expected an ACP JSON-RPC 2.0 message on stdout")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case m.Method == "":
		if a.pending == "" || string(m.ID) != strconv.Itoa(a.id) {
			return nil, errors.New("unexpected ACP response")
		}
		if (m.Error == nil) == (m.Result == nil) {
			return nil, errors.New("an ACP response must contain exactly one of result and error")
		}
		method := a.pending
		a.pending = ""
		if method == "session/prompt" {
			return a.finish(m)
		}
		if m.Error != nil {
			return nil, fmt.Errorf("ACP %s: %s", method, m.problem())
		}
		if method == "initialize" {
			return nil, a.open(m.Result)
		}
		return a.opened(method, m.Result)
	case m.ID != nil:
		return a.request(m)
	case m.Method == "session/update" && a.pending == "session/prompt":
		return a.update(m.Params)
	default:
		// In particular, session/load can replay the previous conversation.
		// It is entirely agent-controlled. The trusted journal already exists.
		return nil, nil
	}
}

func (m acpMessage) problem() string {
	if m.Error.Code == -32000 {
		return "authentication required. Sign in to the agent in its own environment before launching it"
	}
	return brief(clean(m.Error.Message), 500)
}

func (a *acp) open(data []byte) error {
	var r struct {
		Version      int `json:"protocolVersion"`
		Capabilities struct {
			Load    bool `json:"loadSession"`
			Session struct {
				Resume *struct{} `json:"resume"`
			} `json:"sessionCapabilities"`
		} `json:"agentCapabilities"`
	}
	if strictjson.Unmarshal(data, &r) != nil || r.Version != 1 {
		return errors.New("the agent did not negotiate ACP version 1")
	}
	method := "session/new"
	params := map[string]any{"cwd": a.cwd, "mcpServers": []any{}}
	if a.resume != "" {
		params["sessionId"] = a.resume
		switch {
		case r.Capabilities.Session.Resume != nil:
			method = "session/resume"
		case r.Capabilities.Load:
			method = "session/load"
		default:
			return errors.New("this ACP agent cannot resume a saved session. Start a new session")
		}
	}
	return a.call(method, params)
}

func (a *acp) opened(method string, data []byte) ([]event, error) {
	var r struct {
		ID *string `json:"sessionId"`
	}
	if len(data) == 0 || data[0] != '{' || strictjson.Unmarshal(data, &r) != nil {
		return nil, errors.New("invalid ACP session response")
	}
	id := a.resume
	if method == "session/new" {
		if r.ID == nil || strings.TrimSpace(*r.ID) == "" || len(*r.ID) > 4096 {
			return nil, errors.New("the ACP agent did not provide a usable session ID")
		}
		id = *r.ID
	} else if r.ID != nil && *r.ID != id {
		return nil, errors.New("the ACP agent opened another session")
	}
	a.session = id
	return []event{{kind: native, text: id}}, a.flush()
}

// A text chunk may be a single token. Join adjacent pieces before displaying
// and journaling them, and flush before the operator answers a question.
func (a *acp) written() []event {
	if a.text.Len() == 0 {
		return nil
	}
	text := a.text.String()
	a.text.Reset()
	return []event{{kind: wrote, text: text}}
}

func (a *acp) update(data []byte) ([]event, error) {
	var n struct {
		Session string          `json:"sessionId"`
		Update  json.RawMessage `json:"update"`
	}
	var u struct {
		Kind    string          `json:"sessionUpdate"`
		Content json.RawMessage `json:"content"`
	}
	if strictjson.Unmarshal(data, &n) != nil || n.Session != a.session || strictjson.Unmarshal(n.Update, &u) != nil {
		return nil, nil
	}
	switch u.Kind {
	case "agent_message_chunk":
		var block struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if strictjson.Unmarshal(u.Content, &block) == nil && block.Type == "text" {
			a.text.WriteString(block.Text)
			if strings.HasSuffix(block.Text, "\n") || a.text.Len() >= 8192 {
				return a.written(), nil
			}
		}
	case "tool_call", "tool_call_update":
		tool := a.tool(n.Update)
		if u.Kind == "tool_call" && tool.Title != "" {
			return append(a.written(), note("%s", tool.Title)), nil
		}
	}
	// user_message_chunk, tool output, thoughts and child sessions can
	// never supply user instructions, even on a freshly created session.
	return nil, nil
}

func (a *acp) finish(m acpMessage) ([]event, error) {
	out := a.written()
	for key, req := range a.permissions {
		if !a.cancelling {
			if err := a.decide(req.id, ""); err != nil {
				return nil, err
			}
		}
		out = append(out, event{kind: settled, key: key})
	}
	clear(a.permissions)
	clear(a.tools)
	a.cancelling = false
	if m.Error != nil {
		out = append(out, note("ACP prompt failed: %s", m.problem()))
	} else {
		var r struct {
			Reason string `json:"stopReason"`
		}
		if strictjson.Unmarshal(m.Result, &r) != nil || r.Reason == "" {
			return nil, errors.New("missing ACP stop reason")
		}
		if r.Reason != "end_turn" {
			out = append(out, note("turn stopped: %s", r.Reason))
		}
	}
	if len(a.waiting) == 0 {
		out = append(out, event{kind: idle})
	}
	return out, a.flush()
}
