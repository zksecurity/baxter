package config

import (
	"os"
	"strings"
	"testing"
)

// The snippets for operators are complete enough to paste.
func TestSlackSetupSnippets(t *testing.T) {
	doc, err := os.ReadFile("../../docs/setup.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(loadFilledExampleGatewayYAML(t))
	found := 0
	for part := range strings.SplitSeq(string(doc), "```yaml\n") {
		snippet, _, _ := strings.Cut(part, "```")
		if !strings.Contains(snippet, "xoxb-") {
			continue
		}
		found++
		snippet = strings.ReplaceAll(snippet, "REPLACE_ME", "example")
		cfg, err := ParseStrict([]byte(text + "\n" + snippet))
		if err != nil {
			t.Errorf("%v in\n%s", err, snippet)
		} else if cfg.PolicyAgent != nil {
			if _, ok := cfg.SlackThread("brisk-otter"); !ok {
				t.Error("no thread in the snippet")
			}
		}
	}
	if found != 2 {
		t.Errorf("%d snippets", found)
	}
}
