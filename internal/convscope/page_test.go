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
	if want := `⊤ ⇐ request("a, :- !", R, B) ∧ ¬x(R) ∧ B ≠ "v1\.0". n(C) ⇐ u(I) ▷ do fn:group_by(), let C = fn:count(). x() ⇐ a() ∧ b(). # a, b`; b.String() != want {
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

func TestLongRules(t *testing.T) {
	long := `request("git.create_tag", "github.com/acme/widgets-platform", T)`
	for source, want := range map[string]string{
		`deny ( ) :- a("allow()"). # deny()`: `⊥ ⇐ a("allow()"). # deny()`,
		`allow(X) :- deny(X).`:               `allow(X) ⇐ deny(X).`,
		`allow(). deny().`:                   `⊤. ⊥.`,
		// Short rules keep their line.
		`allow() :- a(), b().`: `⊤ ⇐ a() ∧ b().`,
		"# c\nallow() :- " + long + `, matches(T, "v0.*"), !enough(). x(1).`: "# c\n⊤ ⇐ " + long + "\n  ∧ T ∼ v0*\n  ∧ ¬enough(). x(1).",
		// Lines of the author are aligned.
		"allow() :- a(),\n   b().": "⊤ ⇐ a()\n  ∧ b().",
		// A comment inside would swallow what follows.
		"allow() :- a(), # why\n  b().":             "⊤ ⇐ a() ∧ # why\n  b().",
		`p("` + strings.Repeat("x", 100) + `", 1).`: `p("` + strings.Repeat("x", 100) + `", 1).`,
		`allow() :- a("x","y").`:                    `⊤ ⇐ a("x", "y").`,
	} {
		var b strings.Builder
		for _, tok := range withSymbols(tokens(source)) {
			b.WriteString(tok.Text)
		}
		if b.String() != want {
			t.Errorf("got\n%s\nwant\n%s", b.String(), want)
		}
	}
}

func TestPolicyPage(t *testing.T) {
	render := func(policy string) string {
		var b strings.Builder
		p := PolicyPage{ShowSymbols: true, Agent: "<b>ivy", Policy: policy, Prefix: "agent/ivy/"}
		if err := p.Render(&b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	html := render(`allow() :- request("git.push", "github.com/acme/widgets", "<script>x").
deny() :- request("git.push", "github.com/acme/widgets", "main").
allow() :- helper().
helper().`)
	for _, want := range []string{`title="allow()" aria-label="allow()">⊤`, `title="deny()" aria-label="deny()">⊥`, `class="allow">allow</span>()`, `class="deny">deny</span>()`, `>Push</dt>`, `>Denied</dt><dd class="denied"><div>Push <bdi>main</bdi>`, "<h2>Other Rules</h2>", "&lt;script&gt;x", `<span class="name">helper</span>().</pre>`, "&lt;b&gt;ivy"} {
		if !strings.Contains(html, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	for _, absent := range []string{"<script>x", "<b>ivy"} {
		if strings.Contains(html, absent) {
			t.Errorf("page has %q", absent)
		}
	}
	if n := strings.Count(html, "<h3>Git</h3>"); n != 1 {
		t.Errorf("Git is there %d times", n)
	}
	// A deny of everything on a branch belongs to its repository.
	html = render(`allow() :- request("git.fetch", "github.com/acme/widgets"). deny() :- request(_, "github.com/acme/widgets", "main").`)
	if n := strings.Count(html, "<bdi>github.com/acme/widgets</bdi>"); n != 1 || !strings.Contains(html, "Everything on <bdi>main</bdi>") {
		t.Errorf("acme/widgets is there %d times", n)
	}
	// It parses, and says nothing.
	if html = render(`allow() :- request().`); !strings.Contains(html, "Other Rules") {
		t.Error("request() is described")
	}
	// A program that does not parse has no description, and says so.
	html = render(`allow( :-`)
	if strings.Contains(html, `class="service"`) || !strings.Contains(html, `id="words" disabled`) || !strings.Contains(html, `id="raw" checked`) {
		t.Error("a broken program is shown as described")
	}
}

func TestCodeWithoutNotes(t *testing.T) {
	source := "# @goal: Fix it\n\n# @quote agent: Shall I?\n  # @quote user: yes\nallow() :- a(). # @quote user: kept\n# note\ndeny() :- b().\n"
	var got []string
	for _, line := range codeLines(withoutNotes(tokens(source))) {
		var b strings.Builder
		for _, tok := range line {
			b.WriteString(tok.Text)
		}
		got = append(got, strings.TrimSpace(b.String()))
	}
	want := []string{"allow() :- a(). # @quote user: kept", "# note", "deny() :- b()."}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
}
