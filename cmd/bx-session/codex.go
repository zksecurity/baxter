//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// codex drives "codex app-server", the interface of its editor extensions.
// https://developers.openai.com/codex/app-server/
type codex struct {
	p      *process
	opts   options
	resume string

	mu       sync.Mutex
	id       int
	pending  map[int]pendingCall
	thread   string
	turn     string
	starting bool
	waiting  []string          // messages for when the turn can take them
	changes  map[string]string // files of a proposed change
}

type pendingCall struct{ method, text string }

func (c *codex) args(o options, _, resume string) []string {
	c.opts, c.resume = o, resume
	return append([]string{"app-server"}, o.Args...)
}

// call holds c.mu.
func (c *codex) call(method, text string, params any) error {
	c.id++
	if c.pending == nil {
		c.pending = map[int]pendingCall{}
	}
	c.pending[c.id] = pendingCall{method, text}
	return c.p.write(map[string]any{"id": c.id, "method": method, "params": params})
}

func (c *codex) start() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.call("initialize", "", map[string]any{"clientInfo": map[string]string{"name": "bx_session", "title": "bx-session", "version": "1"}})
}

func (c *codex) send(text string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiting = append(c.waiting, text)
	return c.flush()
}

// flush holds c.mu. A message during a turn steers it.
func (c *codex) flush() error {
	for len(c.waiting) > 0 && c.thread != "" && !c.starting {
		text := c.waiting[0]
		c.waiting = c.waiting[1:]
		params := map[string]any{"threadId": c.thread, "input": []any{map[string]string{"type": "text", "text": text}}}
		method := "turn/start"
		if c.turn != "" {
			method, params["expectedTurnId"] = "turn/steer", c.turn
		} else {
			c.starting = true
		}
		if err := c.call(method, text, params); err != nil {
			return err
		}
	}
	return nil
}

func (c *codex) interrupt() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.turn == "" {
		return nil
	}
	return c.call("turn/interrupt", "", map[string]string{"threadId": c.thread, "turnId": c.turn})
}

type codexError struct {
	Message string `json:"message"`
}

func (c *codex) line(data []byte) ([]event, error) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
		Result json.RawMessage `json:"result"`
		Error  *codexError     `json:"error"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("the output of Codex is not JSON: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case m.Method == "":
		return c.response(m.ID, m.Result, m.Error)
	case m.ID != nil:
		return c.request(m.ID, m.Method, m.Params)
	}
	return c.notification(m.Method, m.Params)
}

func (c *codex) response(rawID, result json.RawMessage, failure *codexError) ([]event, error) {
	var id int
	call, ok := pendingCall{}, false
	if json.Unmarshal(rawID, &id) == nil {
		call, ok = c.pending[id]
		delete(c.pending, id)
	}
	if !ok {
		return nil, nil
	}
	if failure != nil {
		switch call.method {
		case "turn/steer":
			// The turn ended meanwhile, or takes no messages.
			c.turn = ""
			c.waiting = append([]string{call.text}, c.waiting...)
			return nil, c.flush()
		case "turn/start":
			c.starting = false
			return []event{note("Codex did not take the message: %s", failure.Message), {kind: idle}}, c.flush()
		case "turn/interrupt":
			return []event{note("%s", failure.Message)}, nil
		}
		return nil, fmt.Errorf("%s: %s", call.method, brief(clean(failure.Message), 500))
	}
	switch call.method {
	case "initialize":
		if err := c.p.write(map[string]any{"method": "initialized"}); err != nil {
			return nil, err
		}
		params := map[string]any{"cwd": c.opts.Workspace}
		if c.opts.CodexSandbox != "" {
			params["sandbox"] = c.opts.CodexSandbox
		}
		if c.resume != "" {
			params["threadId"] = c.resume
			return nil, c.call("thread/resume", "", params)
		}
		return nil, c.call("thread/start", "", params)
	case "thread/start", "thread/resume":
		var r struct {
			Thread struct {
				ID string `json:"id"`
			} `json:"thread"`
		}
		if json.Unmarshal(result, &r) != nil || !uuidForm.MatchString(r.Thread.ID) || c.resume != "" && r.Thread.ID != c.resume {
			return nil, errors.New("the program opened another conversation")
		}
		c.thread = r.Thread.ID
		return []event{{kind: native, text: c.thread}}, c.flush()
	case "turn/start":
		var r struct {
			Turn struct {
				ID string `json:"id"`
			} `json:"turn"`
		}
		_ = json.Unmarshal(result, &r)
		c.starting, c.turn = false, r.Turn.ID
		return nil, c.flush()
	}
	return nil, nil
}

func (c *codex) notification(method string, params json.RawMessage) ([]event, error) {
	var n struct {
		ThreadID  string          `json:"threadId"`
		RequestID json.RawMessage `json:"requestId"`
		Error     *codexError     `json:"error"`
		Turn      struct {
			ID    string      `json:"id"`
			Error *codexError `json:"error"`
		} `json:"turn"`
		Item struct {
			ID      string `json:"id"`
			Type    string `json:"type"`
			Text    string `json:"text"`
			Command string `json:"command"`
			Server  string `json:"server"`
			Tool    string `json:"tool"`
			Changes []struct {
				Path string `json:"path"`
			} `json:"changes"`
		} `json:"item"`
	}
	if json.Unmarshal(params, &n) != nil {
		return nil, nil
	}
	who := ""
	if n.ThreadID != c.thread {
		who = "subagent: "
	}
	switch method {
	case "serverRequest/resolved":
		return []event{{kind: settled, key: string(n.RequestID)}}, nil
	case "error":
		if n.Error != nil {
			return []event{note("%serror: %s", who, n.Error.Message)}, nil
		}
	case "turn/completed":
		if who != "" {
			return nil, nil
		}
		// The answer to turn/start comes first.
		c.turn = ""
		out := []event{{kind: idle}}
		if n.Turn.Error != nil {
			out = append([]event{note("error: %s", n.Turn.Error.Message)}, out...)
		}
		return out, c.flush()
	case "item/started":
		switch n.Item.Type {
		case "commandExecution":
			return []event{note("%s%s", who, n.Item.Command)}, nil
		case "mcpToolCall":
			return []event{note("%s%s %s", who, n.Item.Server, n.Item.Tool)}, nil
		case "fileChange":
			var paths []string
			for _, ch := range n.Item.Changes {
				paths = append(paths, ch.Path)
			}
			if c.changes == nil {
				c.changes = map[string]string{}
			}
			c.changes[n.Item.ID] = strings.Join(paths, "\n")
			return []event{note("%schange %s", who, strings.Join(paths, ", "))}, nil
		}
	case "item/completed":
		// "userMessage" repeats what bx-session sent, but also has what
		// others put in the thread, such as "codex queue" run by the agent.
		if n.Item.Type == "agentMessage" && n.Item.Text != "" {
			if who != "" {
				return []event{note("%s%s", who, n.Item.Text)}, nil
			}
			return []event{{kind: wrote, text: n.Item.Text}}, nil
		}
	}
	return nil, nil
}

func (c *codex) request(id json.RawMessage, method string, params json.RawMessage) ([]event, error) {
	respond := func(v any) error { return c.p.write(map[string]any{"id": id, "result": v}) }
	var r struct {
		ThreadID    string          `json:"threadId"`
		ItemID      string          `json:"itemId"`
		Command     string          `json:"command"`
		Cwd         string          `json:"cwd"`
		Reason      string          `json:"reason"`
		Permissions json.RawMessage `json:"permissions"`
		Questions   []struct {
			ID       string `json:"id"`
			Question string `json:"question"`
			Options  []struct {
				Label string `json:"label"`
			} `json:"options"`
		} `json:"questions"`
	}
	if err := json.Unmarshal(params, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	a := &ask{}
	decide := func(decision string) func() error {
		return func() error { return respond(map[string]string{"decision": decision}) }
	}
	a.allow, a.deny = func([]string) error { return decide("accept")() }, decide("decline")
	switch method {
	case "item/commandExecution/requestApproval":
		a.what = r.Command + "\nin " + r.Cwd
	case "item/fileChange/requestApproval":
		a.what = "change " + c.changes[r.ItemID]
	case "item/permissions/requestApproval":
		a.what = "more permissions " + string(r.Permissions)
		a.allow = func([]string) error {
			return respond(map[string]any{"permissions": r.Permissions, "scope": "turn"})
		}
		a.deny = func() error { return respond(map[string]any{"permissions": struct{}{}}) }
	case "item/tool/requestUserInput":
		for _, q := range r.Questions {
			next := question{text: q.Question}
			for _, o := range q.Options {
				next.options = append(next.options, o.Label)
			}
			a.questions = append(a.questions, next)
		}
		ids := slices.Clone(r.Questions)
		a.allow = func(answers []string) error {
			m := map[string]any{}
			for i, q := range ids {
				m[q.ID] = map[string]any{"answers": []string{answers[i]}}
			}
			return respond(map[string]any{"answers": m})
		}
		a.deny = func() error { return respond(map[string]any{"answers": struct{}{}}) }
	default:
		return []event{note("%s is not supported by bx-session", method)}, c.p.write(map[string]any{"id": id,
			"error": map[string]any{"code": -32601, "message": "not supported by bx-session"}})
	}
	if r.Reason != "" {
		a.what += "\nreason: " + r.Reason
	}
	if r.ThreadID != c.thread {
		a.what = "(subagent) " + a.what
	}
	return []event{{kind: asked, key: string(id), ask: a}}, nil
}
