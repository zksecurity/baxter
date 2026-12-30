//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	maxACPQuestions = 64
	maxACPDetails   = 64 << 10
)

// A permission can refer to an earlier tool call by ID alone. Keep only
// details relevant to displaying that operation, scoped to a single turn.
type acpTool struct {
	ID        string          `json:"toolCallId"`
	Title     string          `json:"title"`
	Kind      string          `json:"kind"`
	Input     json.RawMessage `json:"rawInput"`
	Locations json.RawMessage `json:"locations"`
	Content   json.RawMessage `json:"content"`
}

func (a *acp) tool(data []byte) acpTool {
	var ref struct {
		ID     string `json:"toolCallId"`
		Status string `json:"status"`
	}
	if strictjson.Unmarshal(data, &ref) != nil || ref.ID == "" {
		return acpTool{}
	}
	// Each update supplies only the changed fields. Bound what a program
	// can leave pending, and never present a truncated command.
	t, known := a.tools[ref.ID]
	if ref.Status == "completed" || ref.Status == "failed" || len(data) > maxACPDetails ||
		!known && len(a.tools) >= maxACPQuestions || strictjson.Unmarshal(data, &t) != nil {
		delete(a.tools, ref.ID)
		return acpTool{}
	}
	if a.tools == nil {
		a.tools = make(map[string]acpTool)
	}
	a.tools[t.ID] = t
	return t
}

// A permission relates to one tool call in the current turn. It has no
// effect on Baxter's policy or on what the session records as user input.
type acpPermission struct {
	id            json.RawMessage
	allow, reject string
}

type acpPermissionParams struct {
	Session  string          `json:"sessionId"`
	ToolCall json.RawMessage `json:"toolCall"`
	Options  []struct {
		ID   string `json:"optionId"`
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"options"`
}

func (a *acp) request(m acpMessage) ([]event, error) {
	// Request IDs are strings or integers. Normalize string escapes so
	// that two spellings of the same ID cannot open separate questions.
	if len(m.ID) > 4096 || string(m.ID) == "null" {
		return nil, errors.New("invalid ACP request ID")
	}
	var key string
	var number int64
	if strictjson.Unmarshal(m.ID, &key) == nil {
		key = "s:" + key
	} else if strictjson.Unmarshal(m.ID, &number) == nil {
		key = "n:" + strconv.FormatInt(number, 10)
	} else {
		return nil, errors.New("invalid ACP request ID")
	}
	if a.permissions[key] != nil {
		return nil, errors.New("duplicate ACP permission request")
	}
	if m.Method != "session/request_permission" {
		return nil, a.p.write(map[string]any{"jsonrpc": "2.0", "id": m.ID,
			"error": map[string]any{"code": -32601, "message": "method not supported by bx-session"}})
	}
	var params acpPermissionParams
	if a.pending != "session/prompt" || a.cancelling || len(m.Params) > maxACPDetails ||
		strictjson.Unmarshal(m.Params, &params) != nil || params.Session != a.session {
		return nil, a.decide(m.ID, "")
	}
	req := &acpPermission{id: m.ID}
	description, ok := req.describe(a.tool(params.ToolCall), params)
	if !ok {
		return []event{note("declined an incomplete or ambiguous ACP permission request")}, a.decide(m.ID, "")
	}
	if a.permissions == nil {
		a.permissions = map[string]*acpPermission{}
	}
	if len(a.permissions) >= maxACPQuestions {
		return nil, errors.New("too many pending ACP permission requests")
	}
	a.permissions[key] = req
	answer := func(choice string) error {
		a.mu.Lock()
		defer a.mu.Unlock()
		// The turn may have ended while the user was answering. The
		// agent may even have reused the same ID in a later turn.
		if a.cancelling || a.permissions[key] != req {
			return errors.New("this request is no longer open")
		}
		delete(a.permissions, key)
		return a.decide(req.id, choice)
	}
	q := &ask{what: description, allow: func([]string) error { return answer(req.allow) }, deny: func() error { return answer(req.reject) }}
	return append(a.written(), event{kind: asked, key: key, ask: q}), nil
}

// /allow never selects allow_always. If there is no reject_once, /deny
// cancels the request instead of changing the agent's permanent settings.
func (r *acpPermission) describe(tool acpTool, p acpPermissionParams) (string, bool) {
	if tool.ID == "" {
		return "", false
	}
	ids := map[string]bool{}
	label := ""
	for _, o := range p.Options {
		if o.ID == "" || ids[o.ID] {
			return "", false
		}
		ids[o.ID] = true
		switch o.Kind {
		case "allow_once":
			if r.allow != "" {
				return "", false
			}
			r.allow, label = o.ID, o.Name
		case "reject_once":
			if r.reject != "" {
				return "", false
			}
			r.reject = o.ID
		}
	}
	if r.allow == "" || strings.TrimSpace(label) == "" {
		return "", false
	}
	// Show commands and paths in full, even if the agent supplies a
	// friendly title. Never offer an approval for a bare tool call ID.
	if tool.Kind != "" {
		label += " (" + tool.Kind + ")"
	}
	lines := []string{label}
	if strings.TrimSpace(tool.Title) != "" {
		lines = append(lines, tool.Title)
	}
	for _, field := range []struct {
		name string
		data json.RawMessage
	}{{"Input", tool.Input}, {"Locations", tool.Locations}, {"Content", tool.Content}} {
		switch string(field.data) {
		case "", "null", "[]", "{}":
			continue
		}
		lines = append(lines, field.name+" "+string(field.data))
	}
	return strings.Join(lines, "\n"), len(lines) > 1
}

func (a *acp) decide(id json.RawMessage, choice string) error {
	outcome := map[string]string{"outcome": "cancelled"}
	if choice != "" {
		outcome["outcome"] = "selected"
		outcome["optionId"] = choice
	}
	return a.p.write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"outcome": outcome}})
}
