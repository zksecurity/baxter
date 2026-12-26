package convscope

import (
	_ "embed"
	"html/template"
	"io"
	"regexp"
	"strings"
)

//go:embed page.html
var pageHTML string

var page = template.Must(template.New("page").Parse(pageHTML))

// PolicyPage shows a Datalog policy in words, with symbols and as it is.
type PolicyPage struct {
	Agent, Goal string
	Policy      string
	Prefix      string // the agent's own branches
	Style       string // URL of Baxter's stylesheet
}

type repoLines struct {
	Name string
	Rows []*row
}

// row has all lines with the same action, such as every branch to push to.
type row struct {
	Action string
	Lines  []Line
}

// Render writes the page. A policy that does not parse is only shown as it is.
func (p PolicyPage) Render(w io.Writer) error {
	lines, err := Describe(p.Policy, p.Prefix)
	data := struct {
		PolicyPage
		Broken          bool
		Allowed, Denied []*repoLines
		Other           [][]token
		Symbols, Raw    []token
	}{PolicyPage: p, Broken: err != nil, Raw: tokens(p.Policy), Symbols: withSymbols(tokens(p.Policy))}
	for _, l := range lines {
		switch {
		case !l.Known():
			data.Other = append(data.Other, tokens(l.Rule))
		case l.Block:
			data.Denied = group(data.Denied, l)
		default:
			data.Allowed = group(data.Allowed, l)
		}
	}
	return page.Execute(w, data)
}

func group(repos []*repoLines, l Line) []*repoLines {
	var repo *repoLines
	for _, r := range repos {
		if r.Name == l.Repo {
			repo = r
		}
	}
	if repo == nil {
		repo = &repoLines{Name: l.Repo}
		repos = append(repos, repo)
	}
	for _, r := range repo.Rows {
		if r.Action == l.Action {
			r.Lines = append(r.Lines, l)
			return repos
		}
	}
	repo.Rows = append(repo.Rows, &row{l.Action, []Line{l}})
	return repos
}

// token is a piece of a program. Kind is a class of the stylesheet.
type token struct{ Kind, Text string }

var lexer = regexp.MustCompile(`(#[^\n]*)|("(?:[^"\\\n]|\\.)*")|((?:fn:|:)?[a-z][\w:]*)|([A-Z_]\w*)|([0-9]+)|(:-|\|>|!=|<=|>=|[!=<>])|([(),.\[\]])|(\s+)|(.)`)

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
			case "allow", "block":
				kind = text
			}
			out = append(out, token{kind, text})
			break
		}
	}
	return out
}

var symbol = map[string]string{":-": "⇐", "!": "¬", "!=": "≠", "<=": "≤", ">=": "≥", "|>": "▷"}

// withSymbols writes a program with logic symbols.
func withSymbols(in []token) []token {
	in = withPatterns(in)
	var out []token
	depth, transform := 0, false // after |> a comma is not "and"
	for _, t := range in {
		if t.Kind == "" {
			switch t.Text {
			case "(", "[":
				depth++
			case ")", "]":
				depth--
			case ",":
				if depth == 0 && !transform {
					t = token{"operator", " ∧"}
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
	return out
}

// withPatterns writes matches(B, "agent/.*") as B ∼ agent/*, and with ! as ≁.
func withPatterns(in []token) []token {
	var out []token
	for i := 0; i < len(in); i++ {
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
