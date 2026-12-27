package convscope

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// These tests are for what the second scan by zkao found.

// Only operations of the table exist, also those that look like reading.
func TestUnknownOperationsAreRefused(t *testing.T) {
	for _, op := range []string{"secret.view", "issue.close.view", "bogus.list", "future:delete", "github:contents:write"} {
		req := requestinfo.RequestInfo{Permission: "github:contents:read", Operation: op, Target: "acme/widgets"}
		if run := Evaluate(t.Context(), "allow().", 1, Facts{}, req); run.Allow {
			t.Errorf("%s was allowed", op)
		}
	}
	for _, op := range append([]string{"", "github:contents:read"}, readOperations...) {
		req := requestinfo.RequestInfo{Permission: "github:contents:read", Operation: op, Target: "acme/widgets"}
		if run := Evaluate(t.Context(), `allow() :- request("read", "acme/widgets").`, 1, Facts{}, req); !run.Allow {
			t.Errorf("%s was refused: %s", op, run.Error)
		}
	}
}

func TestQuotesAreWholeWords(t *testing.T) {
	for _, tc := range []struct {
		text, quote string
		want        bool
	}{
		{"decommissioning", "decommission", false},
		{"Should I unpublishable?", "Should I unpublish", false},
		{"push to acme/widgets-old", "push to acme/widgets", false},
		{"push to acme/widgets/x", "push to acme/widgets", false},
		{"look at my-acme/widgets", "acme/widgets please", false},
		{"don't push to main today", "t push to main", false},
		{"yes, now we can't merge it", "yes, now we can", false},
		{"push to acme/widgets.", "push to acme/widgets", true},
		{"push to acme/widgets.\nThen stop", "push to acme/widgets", true},
		{"(push to acme/widgets)", "push to acme/widgets", true},
		{"push to acme/widgets, then stop", "push to acme/widgets", true},
		{"decommissioning, so decommission it", "decommission", true}, // the second time
		{"bitte lösche den Branch über Nacht", "lösche den Branch", true},
		{"push to `acme/widgets`", "push to `acme/widgets`", true},
	} {
		if got := contains(tc.text, tc.quote); got != tc.want {
			t.Errorf("%q in %q: %v, want %v", tc.quote, tc.text, got, tc.want)
		}
	}
}

// Each kind of empty line ends what a reason is for.
func TestBlankLinesEndAReason(t *testing.T) {
	said := []Said{{Text: "Please read acme/widgets files"}}
	const quoted = "# @quote user: Please read acme/widgets files\nallow() :- request(\"git.push\", \"acme/widgets\", \"dev\")."
	for blank, kept := range map[string]bool{"\n": true, "\r\n": true, " \n\t": true, "\n\n": false, "\r\r": false, "\r\n\r\n": false, "\n\r": false, "\n \n": false} {
		checked, _, err := CheckQuotes(quoted+blank+"allow().", said)
		if err != nil {
			continue // refused as a whole
		}
		if got := strings.Contains(checked, "allow()."); got != kept {
			t.Errorf("%q: the rule after it was kept: %v, want %v", blank, got, kept)
		}
	}
}

// Of a long message, the permission agent sees the end. What stood before it can say the
// opposite, so a "yes" to it proves nothing.
func TestAnswerToAClippedMessage(t *testing.T) {
	const ask = "give me the prod-db database credential"
	policy := "# @quote agent: " + ask + "\n# @quote user: Yes.\nallow() :- request(\"secret.raw\", \"prod-db\")."
	for _, tc := range []struct {
		long bool
		want bool
	}{{true, false}, {false, true}} {
		text := ask + ". Please confirm."
		if tc.long {
			text = "Do not " + text + strings.Repeat(".", maxOther-len(text))
		}
		for _, turns := range [][]Turn{
			{{Author: Child, Text: text}, {Author: Parent, Text: "Yes."}},
			{{Author: Parent, Text: "Yes.", Cited: text}},
		} {
			checked, _, err := CheckQuotes(policy, Saids(Compact(turns)))
			if got := err == nil && strings.Contains(checked, "allow()"); got != tc.want {
				t.Errorf("clipped=%v: the rule was kept: %v, want %v", tc.long, got, tc.want)
			}
		}
	}
}
