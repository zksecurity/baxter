package convscope

import (
	_ "embed"
	"html/template"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

//go:embed page.html
var pageHTML string

// Shared by the standalone renderer and the authenticated owner pages.
//
//go:embed views.html
var PolicyViews string

//go:embed views.css
var PolicyCSS string

//go:embed views.js
var PolicyJS []byte

var page = template.Must(template.New("page").Parse(
	strings.NewReplacer("/* views.css */", PolicyCSS, "/* views.js */", string(PolicyJS)).Replace(pageHTML) + PolicyViews))

// PolicyPage shows a Datalog policy in words, with symbols and as it is.
type PolicyPage struct {
	Library     *Library // current presentation metadata
	ShowSymbols bool     // optional alternate notation for the standalone renderer
	Agent       string
	Policy      string
	Prefix      string // the agent's own branches
	Style       string // URL of Baxter's stylesheet
}

// Keep the resource type for groups covering more than one API.
var serviceGroups = map[string]struct{ group, kind string }{
	"": {"everywhere", ""}, "Baxter": {"baxter", ""},
	"Git": {"git", ""}, "GitHub": {"gh", ""}, "GitHub API": {"gh", "API"}, "GitHub GraphQL": {"gh", "GraphQL"}, "GitHub Project": {"gh", "Project"},
	"Hetzner Cloud": {"hetzner", "Cloud"}, "Hetzner Storage": {"hetzner", "Storage"},
	"Cloudflare": {"cloudflare", ""}, "SSH": {"ssh", ""}, "AWS": {"aws", ""},
	"Kubernetes": {"kubernetes", ""},
	"Secret":     {"secret-api", ""}, "Stored Secret": {"secret-raw", ""}, "Signing": {"sign", ""},
}

type service struct {
	groupIcon
	group   string
	Name    string
	Helpers []helperView
	Targets []*target
}

func (v *PolicyView) section(id string) *service {
	for _, s := range v.Services {
		if s.group == id {
			return s
		}
	}
	g := v.Library.effective().groups[id]
	s := &service{group: id, Name: g.Title, groupIcon: g.mark()}
	v.Services = append(v.Services, s)
	return s
}

type target struct {
	Name, Any, Kind string
	Rows            []*row
	Denied          []Line
}

// row has all lines with the same action, such as every branch to push to.
type row struct {
	Action string
	Lines  []Line
}

// Render writes the page. A policy that does not parse is only shown as it is.
func (p PolicyPage) Render(w io.Writer) error {
	return page.Execute(w, p.View())
}

// PolicyView holds the three representations of one policy.
type PolicyView struct {
	PolicyPage
	Broken   bool
	Services []*service
	Other    [][]token
	Symbols  []token
	Raw      [][]token
	Imports  []importedFile
}

func (p PolicyPage) View() PolicyView {
	source, imports := p.Library.separateImports(p.Policy)
	data := PolicyView{PolicyPage: p, Raw: codeLines(tokens(source)), Imports: imports, Symbols: withSymbols(withoutNotes(tokens(source)))}
	program := p.Policy
	if len(imports) > 0 {
		for _, helper := range p.Library.describeHelpers(source) {
			program = source
			section := data.section(helper.group)
			section.Helpers = append(section.Helpers, helper)
		}
	}
	lines, err := Describe(program, p.Prefix)
	data.Broken = err != nil
	for _, l := range lines {
		switch {
		case !l.Known():
			data.Other = append(data.Other, tokens(l.Rule))
		default:
			section := serviceGroups[l.Service]
			data.section(section.group).add(l, section.kind)
		}
	}
	return data
}

func (s *service) add(l Line, kind string) {
	i := slices.IndexFunc(s.Targets, func(t *target) bool { return t.Kind == kind && t.Name == l.Target && (t.Name != "" || t.Any == l.Any) })
	if i < 0 {
		i = len(s.Targets)
		s.Targets = append(s.Targets, &target{Name: l.Target, Any: l.Any, Kind: kind})
	}
	t := s.Targets[i]
	if l.Deny {
		t.Denied = append(t.Denied, l)
		return
	}
	i = slices.IndexFunc(t.Rows, func(r *row) bool { return r.Action == l.Action })
	if i < 0 {
		i = len(t.Rows)
		t.Rows = append(t.Rows, &row{Action: l.Action})
	}
	t.Rows[i].Lines = append(t.Rows[i].Lines, l)
}

// token is a piece of a program. Kind is a class of the stylesheet.
type token struct{ Kind, Text string }

var lexer = regexp.MustCompile(`(#[^\n]*)|("(?:[^"\\\n]|\\.)*")|((?:fn:|:)?[a-z][\w:]*)|([A-Z_]\w*)|([0-9]+)|(:-|\|>|!=|<=|>=|[!=<>])|([(),.\[\]])|(\s+)|(.)`)

// Highlight returns the tokens for the shared code template.
func Highlight(source string) []token { return tokens(source) }

// tokens splits a program for highlighting. The texts together are the program.
func tokens(source string) []token {
	kinds := []string{"comment", "string", "name", "variable", "number", "operator", "", "", ""}
	var out []token
	for _, m := range lexer.FindAllStringSubmatchIndex(source, -1) {
		for i, kind := range kinds {
			if m[2*i+2] < 0 {
				continue
			}
			text := source[m[0]:m[1]]
			switch text {
			case "allow", "deny":
				kind = text
			}
			out = append(out, token{kind, text})
			break
		}
	}
	return out
}

// withoutNotes leaves out the lines with the goal and the quotes. They are for
// the permission agent and CheckQuotes; the trace has them.
func withoutNotes(in []token) []token {
	var out []token
	ownLine, dropped := true, false
	for _, t := range in {
		if dropped {
			t.Text = strings.TrimPrefix(t.Text, "\n") // the end of its line
		}
		_, isQuote := quote(t.Text)
		_, isGoal := comment(t.Text, "@goal:")
		dropped = ownLine && t.Kind == "comment" && (isQuote || isGoal)
		if dropped || t.Text == "" {
			continue
		}
		if strings.TrimSpace(t.Text) != "" {
			ownLine = false
		} else if strings.Contains(t.Text, "\n") {
			ownLine = true
		}
		if len(out) == 0 {
			t.Text = strings.TrimLeft(t.Text, "\n")
		}
		out = append(out, t)
	}
	return out
}

// codeLines splits a program for line numbers.
func codeLines(in []token) [][]token {
	lines := [][]token{nil}
	for _, t := range in {
		for i, text := range strings.Split(t.Text, "\n") {
			if i > 0 {
				lines = append(lines, nil)
			}
			if text != "" {
				lines[len(lines)-1] = append(lines[len(lines)-1], token{t.Kind, text})
			}
		}
	}
	if n := len(lines); n > 1 && lines[n-1] == nil {
		lines = lines[:n-1]
	}
	return lines
}

var symbol = map[string]string{":-": "⇐", "!": "¬", "!=": "≠", "<=": "≤", ">=": "≥", "|>": "▷"}

// withSymbols writes a program with logic symbols.
func withSymbols(in []token) []token {
	in = abbreviate(in)
	var out []token
	depth, transform := 0, false // after |> a comma is not "and"
	for i, t := range in {
		if t.Kind == "" {
			switch t.Text {
			case "(", "[":
				depth++
			case ")", "]":
				depth--
			case ",":
				if depth == 0 && !transform {
					t = token{"operator", and}
				} else if i+1 < len(in) && strings.TrimSpace(in[i+1].Text) != "" {
					t.Text = ", "
				}
			case ".":
				transform = false
			}
		} else if s := symbol[t.Text]; s != "" && t.Kind == "operator" {
			transform = transform || t.Text == "|>"
			t.Text = s
		}
		if t.Kind == "string" {
			// As matches takes it: without quotes a pattern could be misread.
			t.Text = strings.ReplaceAll(t.Text, `\\`, `\`)
		}
		out = append(out, t)
	}
	return splitRules(out)
}

const (
	and     = " ∧"
	maxRule = 76 // characters on one line
)

// splitRules puts each condition of a long rule on its own line, with ∧ below ⇐.
func splitRules(in []token) []token {
	var out []token
	for len(in) > 0 {
		// One rule: up to the full stop outside parentheses.
		end, depth := 0, 0
		for end < len(in) {
			t := in[end]
			end++
			if t.Kind != "" {
				continue
			}
			switch t.Text {
			case "(", "[":
				depth++
			case ")", "]":
				depth--
			}
			if t.Text == "." && depth == 0 {
				break
			}
		}
		start := 0
		for start < end && (in[start].Kind == "comment" || strings.TrimSpace(in[start].Text) == "") {
			start++
		}
		out = append(out, in[:start]...)
		out = append(out, splitRule(in[start:end])...)
		in = in[end:]
	}
	return out
}

func splitRule(rule []token) []token {
	width, column, broken := 0, -1, false
	for i, t := range rule {
		if t.Kind == "comment" {
			return rule
		}
		if t.Text == symbol[":-"] && column < 0 {
			column = width
		}
		broken = broken || t.Text == and && i+1 < len(rule) && strings.Contains(rule[i+1].Text, "\n")
		width += utf8.RuneCountInString(t.Text)
	}
	if column < 0 || width <= maxRule && !broken {
		return rule
	}
	var out []token
	for i, t := range rule {
		switch {
		case t.Text == and && t.Kind == "operator":
			t.Text = "\n" + strings.Repeat(" ", column) + "∧ "
		case i > 0 && rule[i-1].Text == and && strings.TrimSpace(t.Text) == "":
			continue
		}
		out = append(out, t)
	}
	return out
}

// abbreviate gives nullary decisions their own symbols and turns
// matches(B, "agent/.*") into B ∼ agent/* (or ≁ with negation).
func abbreviate(in []token) []token {
	var out []token
	for i := 0; i < len(in); i++ {
		if t := in[i]; t.Kind == "allow" || t.Kind == "deny" {
			if end, ok := emptyCall(in, i+1); ok {
				t.Text = "⊤"
				if t.Kind == "deny" {
					t.Text = "⊥"
				}
				out = append(out, t)
				i = end
				continue
			}
		}
		if in[i].Text == "matches" && in[i].Kind == "name" {
			var args []token
			end := i + 1
			for end < len(in) && in[end].Text != ")" {
				if t := in[end]; strings.TrimSpace(t.Text) != "" {
					args = append(args, t)
				}
				end++
			}
			if end < len(in) && len(args) == 4 && args[0].Text == "(" && args[1].Kind == "variable" && args[2].Text == "," && args[3].Kind == "string" {
				sign := "∼"
				if n := len(out); n > 0 && out[n-1].Text == "!" {
					out, sign = out[:n-1], "≁"
				}
				pattern := strings.ReplaceAll(strings.Trim(args[3].Text, `"`), `\\`, `\`)
				out = append(out, args[1], token{"operator", " " + sign + " "}, token{"string", glob(pattern)})
				i = end
				continue
			}
		}
		out = append(out, in[i])
	}
	return out
}

// emptyCall accepts whitespace, but never arguments or comments.
func emptyCall(in []token, i int) (int, bool) {
	for _, punct := range []string{"(", ")"} {
		for i < len(in) && strings.TrimSpace(in[i].Text) == "" {
			i++
		}
		if i == len(in) || in[i].Text != punct {
			return 0, false
		}
		i++
	}
	return i - 1, true
}
