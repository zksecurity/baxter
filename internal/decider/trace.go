package decider

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"
)

// Call describes one call of a model, for the log.
type Call struct {
	Model  string `json:"model"`
	Effort string `json:"effort,omitempty"`
	// Prompt identifies the instructions, which change between versions of Baxter.
	Prompt       string `json:"prompt,omitempty"`
	Milliseconds int64  `json:"ms"`
	// The provider counts Cached as part of Input, and Reasoning as part of Output.
	Input     int `json:"input_tokens"`
	Cached    int `json:"cached_tokens"`
	Output    int `json:"output_tokens"`
	Reasoning int `json:"reasoning_tokens"`
	// Answer is the text that a permission agent wrote, also if Baxter did not take it.
	Answer string `json:"answer,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Trace collects the calls of one decision.
type Trace struct {
	// PolicyInput is an optional, local diagnostics sink. These bodies
	// contain conversation text and must never be part of Call or the log.
	PolicyInput func(json.RawMessage, string)
	mu          sync.Mutex
	calls       []Call
}

// Calls returns the calls so far.
func (t *Trace) Calls() []Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.calls)
}

type traceKey struct{}

// PolicyInput returns the sink, if enabled for this decision.
func PolicyInput(ctx context.Context) func(json.RawMessage, string) {
	if t, _ := ctx.Value(traceKey{}).(*Trace); t != nil {
		return t.PolicyInput
	}
	return nil
}

// WithTrace returns a context in which a Decider adds its calls to t.
func WithTrace(ctx context.Context, t *Trace) context.Context {
	return context.WithValue(ctx, traceKey{}, t)
}

// Record adds a call that began at start to the trace of ctx, if it has one. It reads the tokens
// from body, the answer of the API.
func Record(ctx context.Context, start time.Time, call Call, body []byte, err error) {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	if t == nil {
		return
	}
	var answer struct {
		Usage struct {
			Input        int `json:"input_tokens"`
			InputDetails struct {
				Cached int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			Output        int `json:"output_tokens"`
			OutputDetails struct {
				Reasoning int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(body, &answer) // without it, the tokens are 0
	u := answer.Usage
	call.Milliseconds = time.Since(start).Milliseconds()
	call.Input, call.Cached, call.Output, call.Reasoning = u.Input, u.InputDetails.Cached, u.Output, u.OutputDetails.Reasoning
	if err != nil {
		call.Error = err.Error()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls = append(t.calls, call)
}
