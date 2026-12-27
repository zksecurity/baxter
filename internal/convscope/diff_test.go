package convscope

import (
	"strings"
	"testing"
)

func TestChanges(t *testing.T) {
	a := "a.\nb.\nc.\nd.\ne.\nf.\ng.\nh."
	b := "a.\nallow().\nc.\nd.\ne.\nf.\ndeny().\nh.\n"
	if diff := Changes(a, a+"\n"); len(diff) != 0 {
		t.Fatal("unchanged", diff)
	}
	diff := Changes(a, b)
	pairs := [][2]int{{1, 1}, {2, 0}, {0, 2}, {3, 3}, {6, 6}, {7, 0}, {0, 7}, {8, 8}}
	if len(diff) != len(pairs) {
		t.Fatalf("changes: %+v", diff)
	}
	for i, ln := range diff {
		if ln.Before != pairs[i][0] || ln.After != pairs[i][1] || ln.Gap != (i == 4) {
			t.Fatalf("line %d: %+v", i, ln)
		}
	}
	if diff[2].Code[0].Kind != "allow" || diff[6].Code[0].Kind != "deny" {
		t.Fatal("missing syntax highlighting")
	}
	if n := len(Changes(strings.Repeat("a.\n", 700), strings.Repeat("b.\n", 700))); n != 1400 {
		t.Errorf("large replacement: %d", n)
	}
}
