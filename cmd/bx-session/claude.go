//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"sync/atomic"
)

// claude drives "claude -p" with JSON on both pipes, as the Agent SDK does.
// https://code.claude.com/docs/en/headless
type claude struct {
	p  *process
	id atomic.Int64
}

func (c *claude) args(o options, uuid, resume string) []string {
	args := []string{"-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", "--permission-prompt-tool", "stdio"}
	if resume != "" {
		args = append(args, "--resume", resume)
	} else {
		args = append(args, "--session-id", uuid)
	}
	return append(args, o.Args...)
}

func (c *claude) control(subtype string) error {
	return c.p.write(map[string]any{"type": "control_request", "request_id": fmt.Sprintf("bx-%d", c.id.Add(1)),
		"request": map[string]any{"subtype": subtype}})
}

func (c *claude) start() error     { return c.control("initialize") }
func (c *claude) interrupt() error { return c.control("interrupt") }

func (c *claude) send(text string) error {
	return c.p.write(map[string]any{"type": "user", "parent_tool_use_id": nil, "message": map[string]any{
		"role": "user", "content": []any{map[string]string{"type": "text", "text": text}}}})
}

func (c *claude) line(data []byte) ([]event, error) {
	var m struct {
		Type      string  `json:"type"`
		Subtype   string  `json:"subtype"`
		SessionID string  `json:"session_id"`
		Parent    *string `json:"parent_tool_use_id"`
		RequestID string  `json:"request_id"`
		IsError   bool    `json:"is_error"`
		Result    string  `json:"result"`
		Message   struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
		Request struct {
			Subtype string          `json:"subtype"`
			Tool    string          `json:"tool_name"`
			Input   json.RawMessage `json:"input"`
			AgentID string          `json:"agent_id"`
		} `json:"request"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("the output of Claude Code is not JSON: %w", err)
	}
	switch m.Type {
	case "system":
		if m.Subtype == "init" && uuidForm.MatchString(m.SessionID) {
			return []event{{kind: native, text: m.SessionID}}, nil
		}
	case "assistant":
		var blocks []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		}
		if json.Unmarshal(m.Message.Content, &blocks) != nil {
			return nil, nil
		}
		var out []event
		for _, b := range blocks {
			switch {
			case b.Type == "tool_use":
				out = append(out, note("%s %s", b.Name, b.Input))
			case b.Type != "text":
			case m.Parent != nil:
				out = append(out, note("subagent: %s", b.Text))
			default:
				out = append(out, event{kind: wrote, text: b.Text})
			}
		}
		return out, nil
	// "user" is the result of a tool, or a prompt that Claude Code wrote itself,
	// such as the report of a background agent or a scheduled task.
	case "result":
		out := []event{{kind: idle}}
		if m.IsError {
			out = append([]event{note("error: %s", m.Result)}, out...)
		}
		return out, nil
	case "control_cancel_request":
		return []event{{kind: settled, key: m.RequestID}}, nil
	case "control_request":
		r := m.Request
		if r.Subtype != "can_use_tool" {
			return nil, c.p.write(map[string]any{"type": "control_response", "response": map[string]any{
				"subtype": "error", "request_id": m.RequestID, "error": "bx-session does not support this request"}})
		}
		respond := func(v any) error {
			return c.p.write(map[string]any{"type": "control_response", "response": map[string]any{
				"subtype": "success", "request_id": m.RequestID, "response": v}})
		}
		a := &ask{what: r.Tool + " " + string(r.Input)}
		if r.AgentID != "" {
			a.what = "(subagent) " + a.what
		}
		a.deny = func() error {
			return respond(map[string]any{"behavior": "deny", "message": "The user declined this."})
		}
		a.allow = func([]string) error {
			return respond(map[string]any{"behavior": "allow", "updatedInput": r.Input})
		}
		if r.Tool == "AskUserQuestion" {
			c.questions(a, r.Input, respond)
		}
		return []event{{kind: asked, key: m.RequestID, ask: a}}, nil
	}
	return nil, nil
}

func (c *claude) questions(a *ask, raw json.RawMessage, respond func(any) error) {
	var in struct {
		Questions []struct {
			Question string `json:"question"`
			Options  []struct {
				Label string `json:"label"`
			} `json:"options"`
		} `json:"questions"`
	}
	input := map[string]any{}
	if json.Unmarshal(raw, &in) != nil || json.Unmarshal(raw, &input) != nil {
		return
	}
	for _, q := range in.Questions {
		next := question{text: q.Question}
		for _, o := range q.Options {
			next.options = append(next.options, o.Label)
		}
		a.questions = append(a.questions, next)
	}
	a.allow = func(answers []string) error {
		m := map[string]string{}
		for i, q := range in.Questions {
			m[q.Question] = answers[i]
		}
		input["answers"] = m
		return respond(map[string]any{"behavior": "allow", "updatedInput": input})
	}
}
