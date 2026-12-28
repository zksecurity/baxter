package gwclient

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

func TestSignAdviceComesFromTheRefusedOperation(t *testing.T) {
	for _, ask := range []grantval.Ask{grantval.AskPolicy, grantval.AskIntent, grantval.AskNewIntent, grantval.AskNobody} {
		for unsigned, err := range map[string]error{"git commit --no-gpg-sign": &MissingSignCommitGrantError{Ask: ask}, "git tag --no-sign": &MissingSignTagGrantError{Ask: ask}} {
			got := err.Error()
			if !strings.Contains(got, ask.Text()) || !strings.Contains(got, unsigned) {
				t.Errorf("expected %q and %q in %q", ask.Text(), unsigned, got)
			}
		}
	}
}
