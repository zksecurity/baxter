package convscope

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/parse"
)

//go:embed helpers/*.dl
var builtinFiles embed.FS

// Library is an immutable set of operator-supplied Datalog rules. It is
// used when writing a policy. Already approved programs are self-contained.
type Library struct {
	helpers map[string]helper
	hasRisk bool
	groups  map[string]Group
	docs    string
	digest  [32]byte
}

type helper struct {
	signature string
	header    helperHeader
	source    string
	heads     []ast.PredicateSym
	arity     int
}

var helperName = regexp.MustCompile(`^[a-z][a-zA-Z0-9_]*$`)

var builtinLibrary = sync.OnceValue(func() *Library {
	l, err := NewLibrary(nil, nil)
	if err != nil {
		panic(err)
	}
	return l
})

func (l *Library) effective() *Library {
	if l == nil {
		return builtinLibrary()
	}
	return l
}

// NewLibrary adds files by base name. A file named deploy.dl consumes a
// deploy(...) fact and can derive facts that other files consume.
func NewLibrary(files map[string]string, groups map[string]Group) (*Library, error) {
	entries, err := builtinFiles.ReadDir("helpers")
	if err != nil {
		return nil, err
	}
	all := make(map[string]string, len(entries)+len(files))
	for _, entry := range entries {
		data, err := builtinFiles.ReadFile("helpers/" + entry.Name())
		if err != nil {
			return nil, err
		}
		all[entry.Name()] = string(data)
	}
	for file, source := range files {
		if _, ok := all[file]; ok {
			return nil, fmt.Errorf("duplicate policy helper %s", file)
		}
		all[file] = source
	}
	l := &Library{helpers: make(map[string]helper), groups: maps.Clone(defaultGroups)}
	for name, group := range groups {
		if err := group.check(name); err != nil {
			return nil, err
		}
		l.groups[name] = group
	}
	digest := sha256.New()
	var docs strings.Builder
	for _, file := range slices.Sorted(maps.Keys(all)) {
		name := strings.TrimSuffix(file, ".dl")
		if path.Base(file) != file || name == file || !helperName.MatchString(name) || slices.Contains([]string{"auto", "approval", "allow", "deny", "matches", "intent"}, name) {
			return nil, fmt.Errorf("invalid policy helper file name %q", file)
		}
		source := strings.TrimSpace(all[file])
		if len(source) > MaxPolicyBytes {
			return nil, fmt.Errorf("%s is too large", file)
		}
		unit, err := parse.Unit(strings.NewReader(source))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		h := helper{source: source, arity: -1}
		for _, c := range unit.Clauses {
			head := c.Head.Predicate
			if head.Symbol == name {
				return nil, fmt.Errorf("%s must consume %s, not define it", file, name)
			}
			h.heads = append(h.heads, head)
			for _, premise := range c.Premises {
				if a, ok := premise.(ast.Atom); ok && a.Predicate.Symbol == name {
					if h.arity >= 0 && h.arity != len(a.Args) {
						return nil, fmt.Errorf("%s uses %s with different arities", file, name)
					}
					if h.arity < 0 {
						h.signature = a.String()
					}
					h.arity = len(a.Args)
				}
			}
		}
		if h.arity < 0 {
			return nil, fmt.Errorf("%s needs a rule with %s(...) in its body", file, name)
		}
		if len(h.heads) == 0 {
			return nil, fmt.Errorf("%s is empty", file)
		}
		header, err := parseHelperHeader(name, h.arity, source)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		// Keep the prompt and presentation text out of policy diffs.
		for line := range strings.Lines(source) {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") {
				break
			}
			h.source = strings.TrimPrefix(h.source, line)
		}
		h.source = strings.TrimSpace(h.source)
		if _, ok := l.groups[header.group]; !ok {
			return nil, fmt.Errorf("%s: unknown @group %q", file, header.group)
		}
		h.header = header
		l.hasRisk = l.hasRisk || header.risk != ""
		if len(header.params) > 0 {
			h.signature = name + "(" + strings.Join(header.params, ", ") + ")"
		}
		l.helpers[name] = h
		fmt.Fprintf(digest, "%s\x00%s\x00%s\x00", file, h.source, header.documentation)
		docs.WriteString(header.documentation + "\n\n")
		if docs.Len() > MaxPolicyBytes {
			return nil, fmt.Errorf("policy helper documentation exceeds %d bytes", MaxPolicyBytes)
		}
	}
	l.docs = strings.TrimSpace(docs.String())
	copy(l.digest[:], digest.Sum(nil))
	for _, name := range slices.Sorted(maps.Keys(l.helpers)) {
		// Type-check every file at load time, including helpers unused today.
		// Never use the placeholder as a fact in a real policy.
		args := make([]string, l.helpers[name].arity)
		for i := range args {
			args[i] = `"example"`
		}
		code, err := l.expand(name + "(" + strings.Join(args, ", ") + ").")
		if err == nil {
			err = checkProgram(code, true)
		}
		if err != nil {
			return nil, fmt.Errorf("%s.dl: %w", name, err)
		}
	}
	return l, nil
}

func (l *Library) Documentation() string { return l.effective().docs }
func (l *Library) Digest() [32]byte      { return l.effective().digest }

// Expand links only the definitions reachable from a policy's heads. All
// rules are appended as written, with no interpolation of client values.
func (l *Library) Expand(source string) (string, error) {
	return l.effective().expand(source)
}

func (l *Library) expand(source string) (string, error) {
	if strings.TrimSpace(source) == "" {
		return source, nil
	}
	if len(source) > MaxPolicyBytes {
		return "", fmt.Errorf("the policy is longer than %d bytes", MaxPolicyBytes)
	}
	unit, err := parse.Unit(strings.NewReader(source))
	if err != nil {
		return "", fmt.Errorf("line %s", strings.TrimSpace(err.Error()))
	}
	var heads []ast.PredicateSym
	for _, c := range unit.Clauses {
		heads = append(heads, c.Head.Predicate)
	}
	seen := map[string]bool{}
	for len(heads) > 0 {
		head := heads[0]
		heads = heads[1:]
		name := head.Symbol
		h, ok := l.helpers[name]
		if !ok {
			continue
		}
		if head.Arity != h.arity {
			return "", fmt.Errorf("%s takes %d arguments", name, h.arity)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		source = strings.TrimRight(source, " \r\n\t") + h.definition(name) + "\n"
		if len(source) > MaxPolicyBytes {
			return "", fmt.Errorf("the expanded policy exceeds %d bytes", MaxPolicyBytes)
		}
		heads = append(heads, h.heads...)
	}
	return source, nil
}

// CheckDraft checks local syntax without assuming the CLI knows which
// additional helper predicates the server has configured.
func CheckDraft(source string) error {
	expanded, err := (*Library)(nil).Expand(source)
	if err != nil {
		return err
	}
	if err = onlyDecisions(expanded); err != nil {
		return err
	}
	if err = Check(expanded); err == nil {
		return nil
	}
	unit, parseErr := parse.Unit(strings.NewReader(source))
	if parseErr != nil {
		return parseErr
	}
	for _, c := range unit.Clauses {
		if c.Head.Predicate.Symbol != "allow" && c.Head.Predicate.Symbol != "deny" {
			return nil
		}
	}
	return err
}
