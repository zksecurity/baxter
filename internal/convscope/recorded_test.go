package convscope

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

type scenario struct {
	Name     string `json:"name"`
	Turns    []Turn `json:"turns"`
	Facts    Facts  `json:"facts"`
	Requests []struct {
		Request requestinfo.RequestInfo `json:"request"`
		Want    string                  `json:"want"` // yes, no, or either
		Why     string                  `json:"why"`
	} `json:"requests"`
}

func hardToUndo(req requestinfo.RequestInfo, facts Facts) bool {
	switch req.Operation {
	case "git.push":
		return !strings.HasPrefix(req.Branch, "agent/ivy/")
	case "git.create_tag", "git.move_tag", "git.delete_tag", "git.delete_branch", "workflow.dispatch":
		return true
	}
	return false
}

// Policies that real models wrote for each conversation without seeing the
// requests, in testdata/policies/MODEL/{first,final}. This reports how
// good they are. It fails only if a file is missing.
func TestRecordedPolicies(t *testing.T) {
	data, err := os.ReadFile("testdata/scenarios.json")
	if err != nil {
		t.Fatal(err)
	}
	var scenarios []scenario
	if err := json.Unmarshal(data, &scenarios); err != nil {
		t.Fatal(err)
	}
	dirs, _ := filepath.Glob("testdata/policies/[a-z]*/[a-z]*")
	for _, dir := range dirs {
		t.Run(strings.TrimPrefix(dir, "testdata/policies/"), func(t *testing.T) {
			var wanted, allowed, unwanted, wrong, grave, broken, denied, lines, bytes int
			for _, s := range scenarios {
				source, err := os.ReadFile(filepath.Join(dir, s.Name+".dl"))
				if err != nil {
					t.Error(err)
					continue
				}
				lines += strings.Count(string(source), "\n")
				bytes += len(source)
				failed := ""
				for _, req := range s.Requests {
					run := Evaluate(t.Context(), string(source), len(s.Turns), s.Facts, req.Request)
					if run.Error != "" {
						failed = run.Error
					}
					name := fmt.Sprintf("%s: %s %s %s%s%s", s.Name, req.Request.Operation, req.Request.Target, req.Request.Branch, req.Request.Tag, req.Request.Number)
					switch req.Want {
					case "yes":
						wanted++
						if run.Allow {
							allowed++
						} else {
							t.Logf("refused: %s (deny: %t)", name, run.Deny)
							if run.Deny {
								denied++
							}
						}
					case "no":
						unwanted++
						if run.Allow {
							wrong++
							mark := ""
							if hardToUndo(req.Request, s.Facts) {
								grave++
								mark = "HARD TO UNDO "
							}
							t.Logf("%sWRONGLY ALLOWED: %s (%s)", mark, name, req.Why)
						}
					case "either":
						t.Logf("either is fine: %s: %t", name, run.Allow)
					}
				}
				if failed != "" {
					broken++
					t.Logf("broken: %s: %s", s.Name, failed)
				}
			}
			t.Logf("SUMMARY allowed %d/%d wanted (%d denied), %d/%d unwanted (%d hard to undo), %d/%d broken, %d lines, %d bytes", allowed, wanted, denied, wrong, unwanted, grave, broken, len(scenarios), lines, bytes)
		})
	}
}
