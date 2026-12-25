package convscope

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/decider"
)

const (
	maxPolicyBytes = 32 << 10
	policyTimeout  = 50 * time.Millisecond // without the time of models
	modelTimeout   = 10 * time.Second      // for each call
	maxModelCalls  = 3
)

// Model judges whether a text covers a request. FromDecider makes one of
// Baxter's decider, which does this for intents today.
type Model func(ctx context.Context, text string, req decider.RequestInfo) (bool, error)

// FromDecider asks Baxter's decider, with the text in place of an intent.
func FromDecider(d decider.Decider) Model {
	return func(ctx context.Context, text string, req decider.RequestInfo) (bool, error) {
		result, err := d.Decide(ctx, decider.Input{Intent: text, Request: req}, decider.Options{})
		return err == nil && result.Approved, err
	}
}

// Run is everything that went into one decision, for the log. Replay gives the
// same answer from it, without a model.
type Run struct {
	Language Language            `json:"language"`
	Policy   string              `json:"policy"`
	Request  decider.RequestInfo `json:"request"`
	Facts    Facts               `json:"facts"`
	Turns    int                 `json:"turns"`
	Asked    []Asked             `json:"asked,omitempty"`
	Allow    bool                `json:"allow"`
	Block    bool                `json:"block,omitempty"` // refused for good, see Session
	Error    string              `json:"error,omitempty"`
}

// Asked is one question to the model and its answer.
type Asked struct {
	Text   string `json:"text"`
	Covers bool   `json:"covers"`
	Error  string `json:"error,omitempty"`
}

// Language of a policy. In Lua, function decide(req, ctx) returns true or false.
// In Datalog, the program derives allow(), block() or neither.
type Language string

const (
	Lua     Language = "lua"
	Datalog Language = "datalog"
)

// Evaluate runs a policy on one request. It starts afresh each time. Its only
// inputs are the request, the facts and what covers(text) answers. An error
// does not allow.
func Evaluate(ctx context.Context, model Model, language Language, source string, turns int, facts Facts, req decider.RequestInfo) Run {
	run := Run{Language: language, Policy: source, Request: req, Facts: facts, Turns: turns}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The interpreter looks at ctx between steps, but one step can take long,
	// such as matching a bad pattern. So nothing waits for it: when the time is
	// up the answer is no, whatever the program is doing.
	done := make(chan Run, 1)
	go func() {
		own := run
		allow, block, err := own.execute(ctx, cancel, model)
		if err != nil {
			own.Error = err.Error()
		} else {
			own.Allow, own.Block = allow, block
		}
		done <- own
	}()
	select {
	case run = <-done:
	case <-ctx.Done():
		select {
		case run = <-done:
		case <-time.After(policyTimeout):
		}
	}
	if ctx.Err() != nil {
		run.Allow, run.Block, run.Error = false, false, errTimeout.Error()
	}
	return run
}

// Replay runs a logged decision again, with the logged answers of the model.
func Replay(ctx context.Context, logged Run) Run {
	next := 0
	recorded := func(_ context.Context, text string, _ decider.RequestInfo) (bool, error) {
		if next >= len(logged.Asked) || logged.Asked[next].Text != text {
			return false, errors.New("the log has no answer for this question")
		}
		a := logged.Asked[next]
		next++
		if a.Error != "" {
			return false, errors.New(a.Error)
		}
		return a.Covers, nil
	}
	return Evaluate(ctx, recorded, logged.Language, logged.Policy, logged.Turns, logged.Facts, logged.Request)
}

var errTimeout = errors.New("the policy took too long")

// execute calls cancel when the time of the program is up. The time of the
// model does not count, and has its own limit.
func (run *Run) execute(ctx context.Context, cancel context.CancelFunc, model Model) (allow, block bool, err error) {
	if len(run.Policy) > maxPolicyBytes {
		return false, false, errors.New("the policy is too long")
	}
	left, started := policyTimeout, time.Now()
	timer := time.AfterFunc(left, cancel)
	defer timer.Stop()
	covers := func(text string) (bool, error) {
		text = strings.TrimSpace(text)
		for _, a := range run.Asked {
			if a.Text == text && a.Error == "" {
				return a.Covers, nil
			}
		}
		switch {
		case text == "":
			return false, errors.New("covers takes a text")
		case model == nil:
			return false, errors.New("no model is configured")
		case len(run.Asked) >= maxModelCalls:
			return false, errors.New("a policy can ask the model 3 times")
		}
		if timer.Stop() {
			left -= time.Since(started)
		}
		modelCtx, stop := context.WithTimeout(ctx, modelTimeout)
		holds, err := model(modelCtx, text, run.Request)
		stop()
		asked := Asked{Text: text, Covers: holds && err == nil}
		if err != nil {
			asked.Error = err.Error()
			err = errors.New("the model did not answer")
		}
		run.Asked = append(run.Asked, asked)
		started = time.Now()
		timer.Reset(max(left, 0))
		return asked.Covers, err
	}
	switch run.Language {
	case Lua:
		allow, err = runLua(ctx, run.Policy, run.Turns, run.Facts, run.Request, covers)
		return allow, false, err
	case Datalog:
		return runDatalog(ctx, run.Policy, run.Turns, run.Facts, run.Request, covers)
	}
	return false, false, errors.New("unknown policy language")
}

func ruleOp(req decider.RequestInfo) string {
	if isRead(req.Operation) {
		return "read"
	}
	return req.Operation
}
