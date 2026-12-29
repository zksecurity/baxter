package convscope

import (
	"regexp"
	"slices"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"

	"github.com/zksecurity/baxter/internal/kube"
)

// A rule for part of one operation must not be bypassed by asking for all of it.
// Never infer an allowance for a different operation.
// The rules alone do not give that. A request that leaves out its last arguments is for
// all of them: an AWS role without a resource reaches every resource. A rule such as
//
//	deny() :- request("aws", "s3", _, _, R), matches(R, ".*secret.*").
//
// does not match it, as there is no R, so the wide request would get what a narrow one
// does not. The same goes for an operation that can do what another one can.

// runCall runs a program on one call.
type runCall func(call) (allow, deny bool, err error)

// deniesPart reports whether a program denies a call or a part of it, whether or not it
// would allow it. So a deny also counts for what another policy allows.
func deniesPart(c call, clauses []ast.Clause, run runCall) (bool, error) {
	if c, ok := c.whole(); ok {
		if _, deny, err := run(c); err != nil || deny {
			return true, err
		}
	}
	predicates := denials(clauses)
	for _, part := range append([]call{c}, c.parts()...) {
		if _, deny, err := run(part); err != nil || deny || dependsOnPart(clauses, part, predicates) {
			return true, err
		}
	}
	return false, nil
}

// denials returns the predicates that deny() depends on.
func denials(clauses []ast.Clause) map[ast.PredicateSym]bool {
	found := map[ast.PredicateSym]bool{{Symbol: "deny"}: true}
	for changed := true; changed; {
		changed = false
		for _, clause := range clauses {
			if !found[clause.Head.Predicate] {
				continue
			}
			for _, premise := range clause.Premises {
				var predicate ast.PredicateSym
				switch p := premise.(type) {
				case ast.Atom:
					predicate = p.Predicate
				case ast.NegAtom:
					predicate = p.Atom.Predicate
				default:
					continue
				}
				if !found[predicate] {
					found[predicate], changed = true, true
				}
			}
		}
	}
	return found
}

// dependsOnPart reports whether a rule for one of the predicates is about a part of what c
// asks for.
func dependsOnPart(clauses []ast.Clause, c call, predicates map[ast.PredicateSym]bool) bool {
	return slices.ContainsFunc(clauses, func(clause ast.Clause) bool {
		return predicates[clause.Head.Predicate] && slices.ContainsFunc(clause.Premises, func(premise ast.Term) bool {
			switch p := premise.(type) {
			case ast.Atom:
				return isPart(p, c) && !ruledOut(clause, p, c)
			case ast.NegAtom:
				return isPart(p.Atom, c)
			}
			return false
		})
	})
}

// permits requires an allowance on this operation. An explicit denial on
// something it includes can veto that allowance.
func permits(c call, clauses []ast.Clause, run runCall) (allow, deny bool, err error) {
	allow, deny, err = run(c)
	if whole, ok := c.whole(); ok && err == nil && !deny {
		var allowWhole bool
		allowWhole, deny, err = run(whole)
		allow = allow || allowWhole
	}
	if err != nil || deny {
		return false, deny, err
	}
	if !allow || partExcluded(clauses, c) {
		return false, false, nil
	}
	for _, part := range c.parts() {
		if _, deny, err := run(part); err != nil || deny || partExcluded(clauses, part) {
			return false, false, err
		}
	}
	return true, false, nil
}

// arg returns an argument, or "" if it is left out.
func (c call) arg(i int) string {
	if i < len(c.args) {
		return c.args[i]
	}
	return ""
}

func newCall(op string, args ...string) call { return call{op: op, args: trimmed(args), exact: op} }

// whole returns the call that c is a part of, although it does not leave out arguments: one
// version of a Lambda function is a part of the function.
func (c call) whole() (call, bool) {
	if c.op != "aws" || c.arg(0) != "lambda" {
		return c, false
	}
	args, found := slices.Clone(c.args), false
	for i, arg := range args {
		// arn:aws:lambda:region:account:function:name:version
		if parts := strings.Split(arg, ":"); len(parts) == 8 && parts[5] == "function" {
			args[i], found = strings.Join(parts[:7], ":"), true
		}
	}
	return newCall(c.op, args...), found
}

// withoutRepositories are what can be read from the API of GitHub and has no data of any
// repository. Keep it short: a deny() for a repository does not count for these.
var withoutRepositories = []string{"api.github.com/user", "api.github.com/rate_limit", "api.github.com/meta"}

// apiParts returns what a request to the API of GitHub can do that has its own operation.
func apiParts(method, route string) []call {
	repository, rest := repositoryIn(route)
	if method == "GET" || method == "HEAD" {
		if repository != "" {
			return []call{newCall("gh.read", repository)}
		}
		if slices.Contains(withoutRepositories, route) {
			return nil
		}
		// Such as a search or the events of a user: it can be from any repository or project.
		return []call{newCall("gh.read"), newCall("gh.project.read")}
	}
	first, _, _ := strings.Cut(rest, "/")
	ops := map[string][]string{
		"git":        {"git.push", "git.delete_branch", "git.create_tag", "git.move_tag", "git.delete_tag"},
		"releases":   {"git.create_tag"},
		"issues":     {"gh.issue.create", "gh.issue.comment", "gh.issue.edit", "gh.issue.state", "gh.pr.comment", "gh.pr.edit", "gh.pr.state"},
		"actions":    {"gh.run.rerun", "gh.workflow.dispatch"},
		"dispatches": {"gh.workflow.dispatch"},
		"labels":     {}, "milestones": {}, "statuses": {}, "check-runs": {}, "check-suites": {}, "deployments": {}, "subscription": {},
	}[first]
	if first == "pulls" {
		segments := append(strings.Split(rest, "/"), "", "") // pulls, number, what of it
		switch what := segments[2]; {
		case what == "merge" || what == "merge-async":
			ops = []string{"git.push", "gh.pr.merge"}
		case what == "update-branch":
			// It pushes to the branch of the pull request, which can be in any repository.
			return []call{newCall("git.push")}
		case what == "" || segments[1] == "comments" || what == "comments" || what == "reviews" || what == "requested_reviewers":
			ops = []string{"gh.pr.create", "gh.pr.edit", "gh.pr.comment", "gh.pr.state", "gh.pr.approve", "gh.pr.review", "gh.pr.request_changes"}
		}
	}
	if ops == nil { // such as contents and merges, the repository itself, or GraphQL
		for _, op := range operations {
			if op.Service == "Git" || op.Service == "GitHub" || op.Service == "GitHub Project" && repository == "" {
				ops = append(ops, op.Op)
			}
		}
	}
	var parts []call
	for _, op := range ops {
		target := repository
		if strings.HasPrefix(op, "git.") && target != "" {
			target = "github.com/" + target
		}
		parts = append(parts, newCall(op, target))
	}
	return parts
}

func (c call) graphParent(typed, path string) call {
	parent := newCall(c.op, c.arg(0), path)
	for _, arg := range c.arguments {
		if typed != arg.Path && !strings.HasPrefix(typed, arg.Path+".") {
			continue
		}
		if typed != path {
			fields := strings.Split(arg.Path, ".")
			arg.Path = strings.Join(slices.DeleteFunc(fields, func(s string) bool { return strings.HasPrefix(s, "<") }), ".")
		}
		parent.arguments = append(parent.arguments, arg)
	}
	return parent
}

// kubeParts returns the reads or writes included in a Kubernetes request.
// Only denials carry over between these operations.
func (c call) kubeParts() []call {
	at := slices.Index(operationByName[c.op].Args, "KubeVerb")
	verb, resource, name := c.arg(at), c.arg(at+1), c.arg(at+2)
	// A list has the whole objects, a watch follows a list, and each of the ways to write
	// an object can do what the others do. Some can also create it.
	verbs := map[string][]string{
		"list": {"get"}, "watch": {"get", "list"}, "deletecollection": {"delete"},
		"update": {"patch", "create"}, "patch": {"update"},
	}[verb]
	var parts []call
	across := c.op == "k8s.cluster" && kube.MayHaveNamespace(verb, resource)
	if across {
		parts = append(parts, newCall("k8s", c.arg(0), "", verb, resource, name))
	}
	add := func(v, r string) {
		parts = append(parts, newCall(c.op, append(slices.Clone(c.args[:at]), v, r, name)...))
		if across {
			parts = append(parts, newCall("k8s", c.arg(0), "", v, r, name))
		}
	}
	for _, v := range verbs {
		add(v, resource)
	}
	parent, sub, _ := strings.Cut(resource, "/")
	if kube.Reads(verb) {
		// GET /status can return the full object. GET /scale reads a
		// subset. Pod logs have their own content and stay separate.
		switch sub {
		case "":
			add("get", parent+"/status")
			add("get", parent+"/scale")
		case "status":
			add("get", parent)
			add("get", parent+"/scale")
		case "scale":
			add("get", parent)
		}
	}
	if verb == "update" || verb == "patch" {
		// Both routes can change the replica count.
		for _, v := range []string{"update", "patch"} {
			switch sub {
			case "":
				add(v, parent+"/scale")
			case "scale":
				add(v, parent)
			}
		}
	}
	return parts
}

// parts returns the calls of other operations that c includes.
func (c call) parts() []call {
	switch c.op {
	case "gh.api":
		return apiParts(c.arg(0), c.arg(1))
	case "gh.graphql":
		// A denial on a parent field also covers its descendants. Check
		// the arguments that belong to this path only. An allowance on
		// a parent field never implicitly allows new response fields.
		parts := []call{newCall("gh.api", "POST", "api.github.com/graphql")}
		var path, typed string
		for field := range strings.SplitSeq(c.arg(1), ".") {
			if typed != "" {
				typed += "."
			}
			typed += field
			if strings.HasPrefix(field, "<") {
				continue
			}
			if path != "" {
				path += "."
			}
			path += field
			if typed != c.arg(1) {
				parts = append(parts, c.graphParent(typed, typed))
			}
			// A type condition narrows the possible objects. It cannot
			// bypass a denial on the same field without a type condition.
			if path != typed {
				parts = append(parts, c.graphParent(typed, path))
			}
		}
		// A node ID can point into any repository or project. An explicit
		// denial on one must still apply to unscoped fields.
		if c.arg(0) == "query" {
			if path == "viewer.login" {
				return parts
			}
			return append(parts, newCall("gh.read"), newCall("gh.project.read"))
		}
		return append(parts, apiParts("POST", "api.github.com/graphql")...)
	case "k8s", "k8s.cluster":
		return c.kubeParts()
	case "ssh.exec":
		if c.arg(2) == "" {
			return []call{newCall("ssh.sftp", c.arg(0), c.arg(1))}
		}
	case "secret.raw":
		return []call{newCall("secret.use", c.arg(0))}
	case "gh.project.write":
		return []call{newCall("gh.project.read", c.arg(0))}
	}
	return nil
}

// partExcluded reports whether a policy makes an exception for a part of what a call asks
// for. An exception is what deny() or a "!" depends on.
//
// It looks at each condition alone, and only at those on arguments of the call. So it can
// also find an exception that does not apply. Then the agent has to ask for the parts that
// it needs.
func partExcluded(clauses []ast.Clause, c call) bool {
	// The predicates that can take a permission away, and what they are made of.
	excludes := map[ast.PredicateSym]bool{{Symbol: "deny"}: true}
	for _, clause := range clauses {
		for _, premise := range clause.Premises {
			if not, ok := premise.(ast.NegAtom); ok {
				excludes[not.Atom.Predicate] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, clause := range clauses {
			if !excludes[clause.Head.Predicate] {
				continue
			}
			for _, premise := range clause.Premises {
				if atom, ok := premise.(ast.Atom); ok && !excludes[atom.Predicate] {
					excludes[atom.Predicate], changed = true, true
				}
			}
		}
	}
	return dependsOnPart(clauses, c, excludes) || slices.ContainsFunc(clauses, func(clause ast.Clause) bool {
		return slices.ContainsFunc(clause.Premises, func(premise ast.Term) bool {
			not, ok := premise.(ast.NegAtom)
			return ok && isPart(not.Atom, c)
		})
	})
}

// ruledOut reports whether a condition of clause is false for all parts of c, when atom is
// about them. Parts only add arguments, so what c has is the same in each.
func ruledOut(clause ast.Clause, atom ast.Atom, c call) bool {
	if atom.Predicate.Symbol != "request" {
		return false
	}
	known := map[ast.Variable]string{}
	for i, value := range c.asked()[:min(len(c.args)+1, len(atom.Args))] {
		if v, ok := atom.Args[i].(ast.Variable); ok && v.Symbol != "_" && value != "" {
			known[v] = value
		}
	}
	value := func(term ast.BaseTerm) (string, bool) {
		if v, ok := term.(ast.Variable); ok {
			text, ok := known[v]
			return text, ok
		}
		return words(term)
	}
	// open is for a value that also stands for the versions of a function.
	open := func(term ast.BaseTerm) (string, bool) {
		v, _ := term.(ast.Variable)
		text, ok := known[v]
		return text, ok && c.hasVersions(text)
	}
	matches := func(atom ast.Atom) (match, sure bool) {
		if atom.Predicate.Symbol != rawMatches {
			return false, false
		}
		text, ok1 := value(atom.Args[0])
		pattern, ok2 := words(atom.Args[1])
		if !ok1 || !ok2 {
			return false, false
		}
		re, err := regexp.Compile(pattern)
		return err == nil && re.MatchString(text), err == nil
	}
	return slices.ContainsFunc(clause.Premises, func(premise ast.Term) bool {
		switch p := premise.(type) {
		case ast.Eq:
			a, ok1 := value(p.Left)
			b, ok2 := value(p.Right)
			if function, ok := open(p.Left); ok && canBeVersion(p.Right, function) {
				return false
			}
			if function, ok := open(p.Right); ok && canBeVersion(p.Left, function) {
				return false
			}
			return ok1 && ok2 && a != b
		case ast.Ineq:
			a, ok1 := value(p.Left)
			b, ok2 := value(p.Right)
			_, left := open(p.Left)
			_, right := open(p.Right)
			return ok1 && ok2 && a == b && !left && !right
		case ast.Atom:
			match, sure := matches(p)
			if function, ok := open(first(p)); ok && sure && !match {
				pattern, _ := words(p.Args[1])
				match = matchesVersion(pattern, function)
			}
			return sure && !match
		case ast.NegAtom:
			match, sure := matches(p.Atom)
			_, versions := open(first(p.Atom))
			return sure && match && !versions
		}
		return false
	})
}

func first(atom ast.Atom) ast.BaseTerm {
	if len(atom.Args) == 0 {
		return nil
	}
	return atom.Args[0]
}

// asked returns the arguments of a request for c. An empty one is for all values.
func (c call) asked() []string {
	asked := append([]string{c.op}, c.args...)
	if c.op == "cloudflare" && c.arg(0) == "account" {
		asked[1] = "" // every zone
	}
	return asked
}

// isPart reports whether atom can be about a part of what c asks for.
func isPart(atom ast.Atom, c call) bool {
	asked := c.asked()
	if atom.Predicate.Symbol == "operation" {
		return c.op == "gh.read" && c.exact == "gh.read" // a request to read everything
	}
	if atom.Predicate.Symbol != "request" {
		return false
	}
	missing := len(atom.Args) > len(asked)
	// The first arguments can be those of the request.
	for i, want := range asked[:min(len(asked), len(atom.Args))] {
		if want == "" { // every zone
			missing = true
			continue
		}
		if c.hasVersions(want) && canBeVersion(atom.Args[i], want) {
			missing = true
			continue
		}
		if text, ok := words(atom.Args[i]); ok && text != want {
			return false
		}
	}
	return missing
}
