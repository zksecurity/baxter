package convscope

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTokensKeepTheProgram(t *testing.T) {
	files, _ := filepath.Glob("testdata/policies/*/*/*.dl")
	sources := []string{"", `allow() :- "open`, "\"a\\\"b\" # c \" d\n é ⇐ \x00 @[1, 2] fn:count() |> do"}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, string(data))
	}
	for _, source := range sources {
		var b strings.Builder
		for _, tok := range tokens(source) {
			b.WriteString(tok.Text)
		}
		if b.String() != source {
			t.Errorf("%q became %q", source, b.String())
		}
	}
}

func TestSymbols(t *testing.T) {
	var b strings.Builder
	for _, tok := range withSymbols(tokens(`allow() :- request("a, :- !", R, B), !x(R), B != "v1\\.0". n(C) :- u(I) |> do fn:group_by(), let C = fn:count(). x() :- a(), b(). # a, b`)) {
		b.WriteString(tok.Text)
	}
	if want := `allow() ⇐ request("a, :- !", R, B) ∧ ¬x(R) ∧ B ≠ "v1\.0". n(C) ⇐ u(I) ▷ do fn:group_by(), let C = fn:count(). x() ⇐ a() ∧ b(). # a, b`; b.String() != want {
		t.Errorf("got  %s\nwant %s", b.String(), want)
	}
}

func TestSymbolsForPatterns(t *testing.T) {
	for source, want := range map[string]string{
		`matches(B, "agent/ivy/.*")`:          "B ∼ agent/ivy/*",
		`x(), !matches(B,"v1\\.[0-9]+"), y()`: "x() ∧ B ≁ v1.<number> ∧ y()",
		`matches(B, "a(b|c),d")`:              "B ∼ ab,d or ac,d",
		`matches("dev", B)`:                   `matches("dev", B)`,
		`matches(B, `:                         `matches(B, `,
	} {
		var b strings.Builder
		for _, tok := range withSymbols(tokens(source)) {
			b.WriteString(tok.Text)
		}
		if b.String() != want {
			t.Errorf("%s: got %s, want %s", source, b.String(), want)
		}
	}
}

func TestPolicyPage(t *testing.T) {
	render := func(policy string) string {
		var b strings.Builder
		p := PolicyPage{Agent: "<b>ivy", Goal: "Fix <i>", Policy: policy, Prefix: "agent/ivy/"}
		if err := p.Render(&b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	html := render(`allow() :- request("git.push", "acme/widgets", "<script>").
block() :- request("git.push", "acme/widgets", "main").
allow() :- helper().
helper().`)
	for _, want := range []string{"<h2>Allowed</h2>", "<h2>Blocked</h2>", "<h2>Other Rules</h2>", "&lt;script&gt;", `<span class="name">helper</span>().</pre>`, "&lt;b&gt;ivy"} {
		if !strings.Contains(html, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	for _, absent := range []string{"<script>", "<b>ivy", "<i>"} {
		if strings.Contains(html, absent) {
			t.Errorf("page has %q", absent)
		}
	}
	// A program that does not parse has no description, and says so.
	html = render(`allow( :-`)
	if strings.Contains(html, "<h2>Allowed</h2>") || !strings.Contains(html, `id="words" disabled`) || !strings.Contains(html, `id="raw" checked`) {
		t.Error("a broken program is shown as described")
	}
}
