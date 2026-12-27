package docs

import (
	"regexp"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/convscope"
)

// The operations are those that Baxter knows, and the example works.
func TestPolicyDocs(t *testing.T) {
	page, err := content.ReadFile("content/policy.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(page), "## Operations\n\n"+convscope.Explorer{}.Operations()+"\n## Names\n\n"+convscope.Explorer{}.Names()) {
		t.Error("content/policy.md does not end with the operations and names of internal/convscope")
	}
	example := regexp.MustCompile("(?s)```prolog\n(.*?)```").FindSubmatch(page)
	if err := (convscope.Policies{Manual: string(example[1])}).Check(); err != nil {
		t.Errorf("the example: %v", err)
	}
}
