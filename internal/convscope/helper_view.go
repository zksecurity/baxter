package convscope

import (
	"fmt"
	"html/template"
	"regexp"
	"slices"
	"strings"

	"codeberg.org/TauCeti/mangle-go/parse"
	"github.com/zksecurity/baxter/resources"
)

type helperHeader struct {
	documentation, title, group, description string
	risk                                     RiskLevel
	params                                   []string
}

var (
	helperParam = regexp.MustCompile(`^[A-Z][A-Za-z0-9_]*$`)
	helperSlot  = regexp.MustCompile(`\{([A-Z][A-Za-z0-9_]*)\}`)
	helperEmoji = regexp.MustCompile(`^\p{So}\x{FE0F}?$`)
)

// The introductory comment doubles as the model's documentation. Display
// annotations are optional. A description references the parameter names
// from the first line, never text or markup supplied by a caller.
func parseHelperHeader(name string, arity int, source string) (helperHeader, error) {
	var h helperHeader
	var lines []string
	for line := range strings.Lines(source) {
		s, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
		if !ok {
			break
		}
		s = strings.TrimSpace(s)
		key, value, _ := strings.Cut(s, ":")
		// Owner UI only. Keep this line out of both the model's instructions
		// and the digest used to invalidate a policy or an approval.
		if key == "@risk" {
			level := RiskLevel(strings.TrimSpace(value))
			if h.risk != "" || level != RiskLow && level != RiskMedium && level != RiskHigh {
				return h, fmt.Errorf("expected a single @risk: low, medium or high")
			}
			h.risk = level
			continue
		}
		if slot := map[string]*string{"@group": &h.group, "@title": &h.title, "@description": &h.description}[key]; slot != nil {
			if *slot != "" || strings.TrimSpace(value) == "" {
				return h, fmt.Errorf("expected a single nonempty %s", key)
			}
			*slot = strings.TrimSpace(value)
			if key == "@description" {
				lines = append(lines, *slot)
			}
			continue
		}
		lines = append(lines, s)
	}
	h.documentation = strings.TrimSpace(strings.Join(lines, "\n"))
	if h.documentation == "" {
		return h, fmt.Errorf("needs an opening comment describing %s", name)
	}
	if h.group == "" {
		h.group = "custom"
	}
	if h.description == "" {
		return h, nil
	}
	params, ok := strings.CutPrefix(lines[0], name+"(")
	if !ok || !strings.HasSuffix(params, ")") {
		return h, fmt.Errorf("start the header with # %s(...) to name the arguments", name)
	}
	params = strings.TrimSuffix(params, ")")
	if params != "" {
		for param := range strings.SplitSeq(params, ",") {
			param = strings.TrimSpace(param)
			if !helperParam.MatchString(param) || slices.Contains(h.params, param) {
				return h, fmt.Errorf("invalid or duplicate parameter %q", param)
			}
			h.params = append(h.params, param)
		}
	}
	if len(h.params) != arity {
		return h, fmt.Errorf("the signature must name %d arguments", arity)
	}
	for _, match := range helperSlot.FindAllStringSubmatch(h.description, -1) {
		if !slices.Contains(h.params, match[1]) {
			return h, fmt.Errorf("unknown parameter %s in @description", match[1])
		}
	}
	for _, param := range h.params {
		if !strings.Contains(h.description, "{"+param+"}") {
			return h, fmt.Errorf("@description must include {%s}", param)
		}
	}
	return h, nil
}

type helperPart struct {
	Text     string
	Argument bool
}

// Group controls presentation only. Neither its name nor its icon is an
// authorization predicate. Distinct groups can share an icon.
type Group struct {
	Title string `yaml:"title"`
	Icon  string `yaml:"icon"`
}

var defaultGroups = map[string]Group{
	"gh": {"GitHub", "gh"}, "git": {"Git", "git"}, "hetzner": {"Hetzner", "hetzner"},
	"cloudflare": {"Cloudflare", "cloudflare"}, "aws": {"AWS", "aws"}, "ssh": {"SSH", "ssh"},
	"kubernetes": {"Kubernetes", "kubernetes"},
	"secret-api": {"Secret", "secret-api"}, "secret-raw": {"Stored Secret", "secret-raw"},
	"sign": {"Signing", "sign"}, "custom": {"Custom Rules", "generic"},
	"baxter": {"Baxter", "generic"}, "everywhere": {"Everywhere", "generic"},
}

var groupName = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)

func (g Group) check(name string) error {
	if !groupName.MatchString(name) || strings.TrimSpace(g.Title) == "" || strings.ContainsAny(g.Title, "\r\n") {
		return fmt.Errorf("invalid policy group %q or missing title", name)
	}
	if g.Icon != "" && g.Icon != "gh" && !resources.HasPermissionIcon(g.Icon) && !helperEmoji.MatchString(g.Icon) {
		return fmt.Errorf("group %s: unknown icon %q", name, g.Icon)
	}
	return nil
}

type groupIcon struct {
	Icon  template.HTML
	Emoji string
}

func (g Group) mark() groupIcon {
	icon := g.Icon
	if icon == "gh" {
		icon = "github"
	}
	if helperEmoji.MatchString(icon) {
		return groupIcon{Emoji: icon}
	}
	return groupIcon{Icon: resources.PermissionIcon(icon)}
}

type helperView struct {
	group string
	Title string
	Risk  RiskLevel
	Parts []helperPart
}

func (h helperHeader) view(name string, args []string) helperView {
	v := helperView{Title: h.title, group: h.group, Risk: h.risk}
	if v.Title == "" {
		v.Title = name
	}
	offset := 0
	for _, m := range helperSlot.FindAllStringSubmatchIndex(h.description, -1) {
		i := slices.Index(h.params, h.description[m[2]:m[3]])
		v.Parts = append(v.Parts, helperPart{Text: h.description[offset:m[0]]}, helperPart{Text: args[i], Argument: true})
		offset = m[1]
	}
	v.Parts = append(v.Parts, helperPart{Text: h.description[offset:]})
	return v
}

func (h helper) definition(name string) string { return "\n\n# " + name + ".dl\n" + h.source }

type importedFile struct {
	groupIcon
	Risk      RiskLevel
	Signature []token
	Lines     [][]token
	Symbols   []token
}

func (h helper) imported(g Group) importedFile {
	code := tokens(h.source)
	return importedFile{groupIcon: g.mark(), Risk: h.header.risk, Signature: tokens(h.signature), Lines: codeLines(code), Symbols: withSymbols(withoutNotes(code))}
}

func (l *Library) separateImports(policy string) (string, []importedFile) {
	l = l.effective()
	source, names := l.importNames(policy)
	var imports []importedFile
	for _, name := range names {
		h := l.helpers[name]
		imports = append(imports, h.imported(l.groups[h.header.group]))
	}
	return source, imports
}

// Comments in a submitted policy must never be able to hide rules. Only
// fold files when linking the visible program reproduces the full policy.
func (l *Library) importNames(policy string) (string, []string) {
	if !strings.Contains(policy, ".dl\n") {
		return policy, nil
	}
	l = l.effective()
	source := strings.TrimSuffix(policy, "\n")
	var imports []string
	for {
		before := source
		for name, h := range l.helpers {
			if prefix, ok := strings.CutSuffix(source, h.definition(name)); ok {
				imports = append(imports, name)
				source = prefix
				break
			}
		}
		if source == before {
			break
		}
	}
	if len(imports) == 0 {
		return policy, nil
	}
	exact, err := l.expand(source)
	if err != nil || exact != policy {
		return policy, nil
	}
	slices.Reverse(imports)
	return source, imports
}

// Only a direct fact with an operator-provided description can stand in for
// its definition. A conditional use needs its full rules on screen.
func (l *Library) describeHelpers(source string) []helperView {
	l = l.effective()
	unit, err := parse.Unit(strings.NewReader(source))
	if err != nil {
		return nil
	}
	var views []helperView
	for _, c := range unit.Clauses {
		name := c.Head.Predicate.Symbol
		h, ok := l.helpers[name]
		if !ok {
			continue
		}
		if h.header.description == "" || len(c.Premises) != 0 || c.Transform != nil || c.HeadTime != nil {
			return nil
		}
		var args []string
		for _, arg := range c.Head.Args {
			value, ok := words(arg)
			if !ok {
				return nil
			}
			args = append(args, value)
		}
		views = append(views, h.header.view(name, args))
	}
	return views
}
