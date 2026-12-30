package convscope

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/engine"
	"codeberg.org/TauCeti/mangle-go/unionfind"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// RiskLevel is optional metadata in the introductory comment of an installed
// helper. It is never a Datalog predicate, a model input or an access check.
type RiskLevel string

const (
	RiskLow    RiskLevel = "low"
	RiskMedium RiskLevel = "medium"
	RiskHigh   RiskLevel = "high"
)

// Rating combines independent ways to allow an operation. Automatic means
// at least one path also needs the ordinary rating for the operation.
type Rating struct {
	Level     RiskLevel
	Helper    string
	Automatic bool
}

func (level RiskLevel) Higher(other RiskLevel) bool {
	levels := []RiskLevel{"", RiskLow, RiskMedium, RiskHigh}
	return slices.Index(levels, level) > slices.Index(levels, other)
}

func (r Rating) combine(other Rating) Rating {
	if other.Level.Higher(r.Level) ||
		other.Level == r.Level && other.Helper < r.Helper {
		r.Level, r.Helper = other.Level, other.Helper
	}
	r.Automatic = r.Automatic || other.Automatic
	return r
}

// GrantDisplay is an immutable description of a granted request for the
// owner page. The library used for display may change without re-authorizing.
type GrantDisplay struct {
	policies []string
	request  requestinfo.RequestInfo
}

// No evidence has to be retained for a policy without any imports. Preserve
// the request facts, never a pointer to a live session or its authorizer.
func NewGrantDisplay(req requestinfo.RequestInfo, policies []string) *GrantDisplay {
	if !slices.ContainsFunc(policies, func(s string) bool { return strings.Contains(s, ".dl\n") }) {
		return nil
	}
	req.Workflow = slices.Clone(req.Workflow)
	req.GraphQL = slices.Clone(req.GraphQL)
	req.MCPArguments = slices.Clone(req.MCPArguments)
	return &GrantDisplay{policies: slices.Clone(policies), request: req}
}

// DisplayRating replays only the matching positive derivations for a live
// grant. The gateway already decided access. It never waits on this work.
// A deadline, unknown input, or incomplete explanation keeps the default.
func (l *Library) DisplayRating(ctx context.Context, g *GrantDisplay) Rating {
	if g == nil || ctx.Err() != nil {
		return Rating{}
	}
	l = l.effective()
	if !l.hasRisk {
		return Rating{}
	}
	var result Rating
	for _, source := range g.policies {
		if ctx.Err() != nil {
			return Rating{}
		}
		_, names := l.importNames(source)
		if !slices.ContainsFunc(names, func(n string) bool { return l.helpers[n].header.risk != "" }) {
			result.Automatic = true
			continue
		}
		r := l.explainRisk(ctx, source, names, g.request)
		result = result.combine(r)
	}
	return result
}

// The replay uses the same canonical requests and facts as the grant.
// A GraphQL document may require several independent permissions.
func (l *Library) explainRisk(ctx context.Context, source string, names []string, req requestinfo.RequestInfo) Rating {
	fallback := Rating{Automatic: true}
	asked, err := callOf(req)
	if err != nil || ctx.Err() != nil {
		return fallback
	}
	p, err := compile(source, req.AgentID)
	if err != nil {
		return fallback
	}
	// The linker appends the verified files in order. Never trust a "# file"
	// comment or a similarly named predicate in an authored rule.
	origin := make([]string, len(p.clauses))
	end := len(origin)
	for _, name := range slices.Backward(names) {
		start := end - len(l.helpers[name].heads)
		if start < 0 {
			return fallback
		}
		for i := start; i < end; i++ {
			origin[i] = name
		}
		end = start
	}
	owners := make(map[string][]string)
	n := 0
	for i, clause := range p.clauses {
		if len(clause.Premises) == 0 {
			continue
		}
		if n >= len(p.info.Rules) || p.info.Rules[n].Head.Predicate != clause.Head.Predicate {
			return fallback
		}
		key := p.info.Rules[n].String()
		owners[key] = append(owners[key], origin[i])
		n++
	}
	if n != len(p.info.Rules) {
		return fallback
	}
	var result Rating
	for _, check := range asked.checks() {
		calls := []call{check}
		if whole, ok := check.whole(); ok {
			calls = append(calls, whole)
		}
		matched := false
		for _, c := range calls {
			if ctx.Err() != nil {
				return fallback
			}
			t := riskTrace{owners: owners, edges: make(map[string][]riskEdge)}
			for _, fact := range p.info.InitialFacts {
				t.edges[fact.String()] = []riskEdge{{}}
			}
			ok, deny, err := evalDatalog(ctx, allowed, p.info, Facts{Agent: req.AgentID}, c, engine.WithDerivationRecorder(&t))
			if err != nil || deny || t.overflow {
				return fallback
			}
			if ok {
				matched = true
				result = result.combine(t.resolve(l, allowed.String()))
			}
		}
		if !matched {
			return fallback
		}
	}
	return result
}

// An edge connects a grounded helper output to the concrete helper call
// that produced it. Following names alone would confuse two repositories
// covered by different instances of the same helper.
type riskEdge struct {
	owner string
	input string
}

type riskTrace struct {
	owners   map[string][]string
	edges    map[string][]riskEdge
	count    int
	bytes    int
	overflow bool
}

func (t *riskTrace) RuleFired(rule ast.Clause, head ast.Atom, _ unionfind.UnionFind, premises []ast.Atom) {
	if t.overflow {
		return
	}
	key := head.String()
	owners := t.owners[rule.String()]
	if len(owners) == 0 {
		t.overflow = true
		return
	}
	for _, owner := range owners {
		t.count++
		if t.count > maxFacts {
			t.overflow = true
			return
		}
		edge := riskEdge{owner: owner}
		if owner != "" {
			for _, premise := range premises {
				if premise.Predicate.Symbol == owner {
					if edge.input != "" {
						t.overflow = true
						return
					}
					edge.input = premise.String()
				}
			}
		}
		// A large GraphQL argument may be repeated in many derivations.
		// Cap retained text separately from the number of derived facts.
		t.bytes += len(key) + len(edge.input)
		if t.bytes > 1<<20 {
			t.overflow = true
			return
		}
		t.edges[key] = append(t.edges[key], edge)
	}
}

// Transforms are rejected at policy validation.
func (t *riskTrace) LetEmit(ast.Clause, ast.Atom, ast.ConstSubstList, ast.Atom) { t.overflow = true }
func (t *riskTrace) DoEmit(ast.Clause, ast.Atom, []ast.Constant, []ast.Atom, ast.Atom) {
	t.overflow = true
}

func (t *riskTrace) resolve(l *Library, fact string) Rating {
	var out Rating
	seen := map[string]bool{}
	work := []string{fact}
	for len(work) > 0 {
		key := work[0]
		work = work[1:]
		if seen[key] {
			continue
		}
		seen[key] = true
		edges := t.edges[key]
		if len(edges) == 0 {
			out.Automatic = true
		}
		for _, e := range edges {
			h := l.helpers[e.owner].header
			switch {
			case h.risk != "":
				out = out.combine(Rating{Level: h.risk, Helper: cmp.Or(h.title, e.owner)})
			case e.input != "":
				work = append(work, e.input)
			default:
				out.Automatic = true
			}
		}
	}
	if out.Level == "" {
		out.Automatic = true
	}
	return out
}
