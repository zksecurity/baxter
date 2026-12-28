package convscope

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestHelperRiskOnlyAffectsDisplay(t *testing.T) {
	const code = `# publish_notes()
# @title: Publish Notes
# @description: Update the knowledge base.
allow() :- publish_notes(), request("git.push", "github.com/rot256/knowledge", "main").`
	library := func(header string) *Library {
		t.Helper()
		l, err := NewLibrary(map[string]string{
			"publish_notes.dl": strings.Replace(code, "# @title:", header+"# @title:", 1),
			"protected.dl":     "# protected()\n# @risk: high\n" + `allow() :- protected(), request("git.push", "github.com/rot256/knowledge", "main").`,
			"private_notes.dl": "# private_notes(Repo)\n# @risk: medium\ngh_read_repo(Repo) :- private_notes(Repo).",
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	plain, rated := library(""), library("# @risk: low\n")
	if plain.Digest() != rated.Digest() || plain.Documentation() != rated.Documentation() || strings.Contains(rated.Documentation(), "@risk") {
		t.Fatal("visual annotation changed the model prompt or policy digest")
	}
	push := request("git.push", "github.com/rot256/knowledge", "main", "")
	other := request("git.push", "github.com/rot256/private", "main", "")
	for _, tc := range []struct {
		code      string
		want      RiskLevel
		automatic bool
	}{
		{`publish_notes().`, RiskLow, false},
		{`publish_notes(). allow() :- request("git.push", "github.com/rot256/private").`, RiskLow, false},
		{`publish_notes(). allow() :- request("git.push").`, RiskLow, true},
		{`publish_notes(). allow().`, RiskLow, true},
		{`publish_notes(). protected().`, RiskHigh, false},
		{`protected(). publish_notes().`, RiskHigh, false},
		{`# @risk: low
allow() :- request("git.push").`, "", false},
		{`publish_notes(). allow() :- publish_notes(), request("git.push", "github.com/rot256/knowledge", "main").`, RiskLow, true},
	} {
		a, err := plain.Expand(tc.code)
		if err != nil {
			t.Fatal(err)
		}
		b, err := rated.Expand(tc.code)
		if err != nil || a != b {
			t.Fatal("risk changed the linked program", err)
		}
		if r := Evaluate(t.Context(), b, Facts{}, push); !r.Allow || r.Error != "" {
			t.Fatalf("%s: %s", tc.code, r.Error)
		}
		g := NewGrantDisplay(push, []string{b})
		if r := rated.DisplayRating(t.Context(), g); r.Level != tc.want || r.Automatic != tc.automatic {
			t.Errorf("%s: rating %+v, want %s/automatic=%v", tc.code, r, tc.want, tc.automatic)
		}
		if r := plain.DisplayRating(t.Context(), g); r.Level == RiskLow {
			t.Error("old rating survived removal")
		}
	}
	b, _ := rated.Expand("publish_notes().")
	if r := Evaluate(t.Context(), b, Facts{}, other); r.Allow || r.Error != "" {
		t.Fatal("risk broadened access")
	}
	if r := rated.DisplayRating(t.Context(), NewGrantDisplay(other, []string{b})); r.Level != "" {
		t.Fatal("another repository inherited the rating")
	}
	if r := rated.DisplayRating(t.Context(), NewGrantDisplay(push, []string{b, "allow()."})); !r.Automatic || r.Level != RiskLow {
		t.Fatalf("independent broad approval was lost: %+v", r)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r := rated.DisplayRating(ctx, NewGrantDisplay(push, []string{b})); r.Level != "" {
		t.Fatal("canceled explanation changed the default")
	}
	var out bytes.Buffer
	if err := (PolicyPage{Policy: b, Library: rated}).Render(&out); err != nil || !strings.Contains(out.String(), `data-risk="low">low risk`) {
		t.Fatal("rating missing from policy view", err)
	}

	linked, err := rated.Expand(`private_notes("rot256/knowledge"). gh_read_repo("rot256/private").`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		repo string
		want RiskLevel
	}{{"rot256/knowledge", RiskMedium}, {"rot256/private", ""}} {
		g := NewGrantDisplay(request("gh.read", tc.repo, "", ""), []string{linked})
		if r := rated.DisplayRating(t.Context(), g); r.Level != tc.want {
			t.Errorf("nested helper for %s: %+v", tc.repo, r)
		}
	}
}

func TestHelperRiskValidation(t *testing.T) {
	for _, header := range []string{"# @risk: urgent", "# @risk:", "# @risk: low\n# @risk: high"} {
		if _, err := NewLibrary(map[string]string{"custom.dl": "# custom()\n" + header + "\nallow() :- custom()."}, nil); err == nil || !strings.Contains(err.Error(), "@risk") {
			t.Errorf("accepted %q: %v", header, err)
		}
	}
}
