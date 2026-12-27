package convscope

import (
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
