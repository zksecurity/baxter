package convscope

import (
	"context"
	"slices"
	"testing"

	"github.com/zksecurity/baxter/internal/decider"
)

// The model is asked only when its answer can change the outcome.
func TestAsksOnlyWhatMatters(t *testing.T) {
	const (
		is  = `request("issue.comment", "acme/widgets")`
		not = `request("git.push", "acme/widgets")`
	)
	for name, tc := range map[string]struct {
		policy string
		yes    []string // what the model says yes to
		asked  []string
		allow  bool
		block  bool
	}{
		"another operation":    {`allow() :- covers("a"), ` + not + `.`, nil, nil, false, false},
		"allowed by a rule":    {`allow() :- ` + is + `, covers("a"). allow() :- ` + is + `.`, nil, nil, true, false},
		"blocked by a rule":    {`allow() :- covers("a"). block() :- ` + is + `.`, nil, nil, false, true},
		"block may still win":  {`allow() :- ` + is + `. block() :- covers("a").`, []string{"a"}, []string{"a"}, false, true},
		"no block after all":   {`allow() :- ` + is + `. block() :- covers("a").`, nil, []string{"a"}, true, false},
		"one yes is enough":    {`allow() :- covers("a"). allow() :- covers("b").`, []string{"a"}, []string{"a"}, true, false},
		"one no is enough":     {`allow() :- covers("a"), covers("b").`, nil, []string{"a"}, false, false},
		"the second decides":   {`allow() :- covers("a"). allow() :- covers("b").`, []string{"b"}, []string{"a", "b"}, true, false},
		"through not, a yes":   {`odd() :- covers("a"). allow() :- ` + is + `, !odd().`, []string{"a"}, []string{"a"}, false, false},
		"through not, a no":    {`odd() :- covers("a"). allow() :- ` + is + `, !odd().`, nil, []string{"a"}, true, false},
		"both ways the same":   {`odd() :- covers("a"). allow() :- odd(). allow() :- !odd().`, nil, nil, true, false},
		"unused helper":        {`odd() :- covers("a"). allow() :- ` + is + `.`, nil, nil, true, false},
		"many, none matters":   {`x() :- covers("a"). x() :- covers("b"). x() :- covers("c"). allow() :- ` + is + `. allow() :- x().`, nil, nil, true, false},
		"same text, two rules": {`allow() :- covers("a"), ` + not + `. allow() :- covers(" a "), ` + is + `.`, []string{"a"}, []string{"a"}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			model := func(_ context.Context, text string, _ decider.RequestInfo) (bool, error) {
				return slices.Contains(tc.yes, text), nil
			}
			req := decider.RequestInfo{Operation: "issue.comment", Target: "acme/widgets", Number: "7"}
			run := Evaluate(t.Context(), model, Datalog, tc.policy, 1, Facts{}, req)
			var asked []string
			for _, a := range run.Asked {
				asked = append(asked, a.Text)
			}
			if run.Error != "" || run.Allow != tc.allow || run.Block != tc.block || !slices.Equal(asked, tc.asked) {
				t.Errorf("allow %t, block %t, asked %q, error %q", run.Allow, run.Block, asked, run.Error)
			}
			if again := Replay(t.Context(), run); again.Allow != run.Allow || again.Block != run.Block || again.Error != "" {
				t.Errorf("replay: %+v", again)
			}
		})
	}
}
