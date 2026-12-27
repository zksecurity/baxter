package convscope

import (
	"fmt"
	"slices"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"

	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerroute"
)

// A request to an API is its method and path. For some, Baxter also has a name, and a policy
// sees both:
//
//	request("hcloud", "ci", "DELETE", "/v1/servers/7")
//	request("hcloud.server.delete", "ci", "7")
//
// They are one request, so what one of them denies is denied. A service gets names here without
// a change to rules that are there already: only a rule that writes the name sees that fact, as
// it is a predicate of its own (namedRequest). For request(Op, ...) the operation is still
// "hcloud", and counting requests still gives one.
//
// A request without a name has only its method and path, and so has a rule for it.

// namedRequest is the predicate of request("hcloud.server.delete", ...) inside Baxter.
const namedRequest = "named_request"

// routeByName has the route of each name.
var routeByName = func() map[string]hetznerroute.Operation {
	m := map[string]hetznerroute.Operation{}
	for _, op := range hetznerroute.Operations {
		m[op.Name] = op
	}
	return m
}()

var namedOperations = func() []Operation {
	var out []Operation
	for _, op := range hetznerroute.Operations {
		service, _, _ := strings.Cut(op.Name, ".")
		title := map[string]string{"hcloud": "Hetzner Cloud", "storage": "Hetzner Storage"}[service]
		out = append(out, Operation{Op: op.Name, Args: append([]string{"Project"}, op.Args...), Service: title, Title: titleOf(op.Name), Risky: op.Route.Method != "GET"})
	}
	return out
}()

func isNamed(op string) bool {
	_, ok := routeByName[op]
	return ok
}

// titleOf writes hcloud.server.delete as "Delete Server", and hcloud.server.attach_iso as
// "Server: Attach ISO".
func titleOf(name string) string {
	parts := strings.Split(name, ".")
	kind, action := parts[1], parts[2]
	if parts[0] == "storage" && !strings.HasPrefix(kind, "inference_") {
		kind = "storage_" + kind
	}
	title := func(text string) string {
		var out []string
		for _, word := range strings.Split(text, "_") {
			switch word {
			case "ip", "ssh", "dns", "iso", "ttl":
				word = strings.ToUpper(word)
			case "to", "from":
			case "rrset":
				word = "Record"
			case "ips":
				word = "IPs"
			case "poweron":
				word = "Power On"
			case "poweroff":
				word = "Power Off"
			default:
				word = strings.ToUpper(word[:1]) + word[1:]
			}
			out = append(out, word)
		}
		return strings.Join(out, " ")
	}
	of := title(kind)
	switch {
	case strings.Contains(action, "_"):
		return of + ": " + title(action)
	case action == "list" && kind != "pricing":
		of = strings.TrimSuffix(of, "x") + map[bool]string{true: "xes", false: "s"}[strings.HasSuffix(of, "x")]
	}
	return title(action) + " " + of
}

// name returns the name of a call and its arguments. It is false for a call that has none, such
// as one for a whole project.
func (c call) name() (op string, args []string, ok bool) {
	for api, service := range hetznerroute.Services {
		if c.op != service || len(c.args) != 3 {
			continue
		}
		named, ids, ok := hetznerroute.NameOf(api, c.args[1], c.args[2])
		if !ok {
			return "", nil, false
		}
		args = append([]string{c.args[0]}, ids...)
		for i, kind := range operationByName[named.Name].Args {
			if lowerCase[kind] { // see lowerNames
				args[i] = strings.ToLower(args[i])
			}
		}
		return named.Name, args, true
	}
	return "", nil, false
}

// raw returns a call that is written with a name as its method and path, if it has all IDs.
func (c call) raw() call {
	op, ok := routeByName[c.op]
	if !ok || len(c.args) != len(op.Args)+1 {
		return c
	}
	path := op.Route.Template
	for i, param := range op.Route.IDParams {
		path = strings.Replace(path, "{"+param+"}", c.args[i+1], 1)
	}
	service, _, _ := strings.Cut(c.op, ".")
	return newCall(service, c.args[0], op.Route.Method, "/v1"+path)
}

// askedFor returns what c asks for in the form that atom has. narrower says that atom is about
// less: a rule for hcloud.server.delete is about a part of a request for the whole project.
func (c call) askedFor(atom ast.Atom) (asked []string, narrower, ok bool) {
	switch atom.Predicate.Symbol {
	case "request":
		return c.asked(), false, true
	case namedRequest:
	default:
		return nil, false, false
	}
	if op, args, ok := c.name(); ok {
		return append([]string{op}, args...), false, true
	}
	if isNamed(c.op) {
		return c.asked(), false, true
	}
	op, _ := words(atom.Args[0])
	service, _, _ := strings.Cut(op, ".")
	if c.op != service || len(c.args) > 2 || c.arg(1) != "" && c.arg(1) != routeByName[op].Route.Method {
		return nil, false, false // a request with a path and no name is for something else
	}
	return []string{op, c.arg(0)}, true, true
}

// namesInPlace refuses a name anywhere but in request("hcloud.server.delete", ...). With a
// variable, as in request(Op, P), Op != "hcloud.server.delete", it would say nothing.
func namesInPlace(clause ast.Clause) error {
	check := func(terms ...ast.BaseTerm) error {
		for _, term := range terms {
			if op, ok := words(term); ok && isNamed(op) {
				return fmt.Errorf("write %s as request(%q, ...) in a rule: a variable for the operation never has this name", op, op)
			}
		}
		return nil
	}
	asks := map[string]bool{}
	for _, premise := range clause.Premises {
		if atom, ok := premise.(ast.Atom); ok && atom.Predicate.Symbol == "request" && len(atom.Args) > 0 {
			op, _ := words(atom.Args[0])
			asks[op] = true
		}
	}
	atoms := append([]ast.Atom{}, clause.Head)
	for _, premise := range clause.Premises {
		switch p := premise.(type) {
		case ast.Atom:
			atoms = append(atoms, p)
		case ast.NegAtom:
			atoms = append(atoms, p.Atom)
		case ast.Eq:
			if op, ok := words(p.Right); ok && asks[op] {
				continue // request(Op, P), Op = "hcloud.server.delete", see nameOperation
			}
			if err := check(p.Left, p.Right); err != nil {
				return err
			}
		case ast.Ineq:
			if err := check(p.Left, p.Right); err != nil {
				return err
			}
		}
	}
	for _, atom := range atoms {
		args := atom.Args
		if atom.Predicate.Symbol == "request" && len(args) > 0 {
			args = args[1:]
		}
		if err := check(args...); err != nil {
			return err
		}
	}
	return nil
}

// checkIDs refuses a name where a request has an ID, as such a rule would never match.
func checkIDs(op Operation, atom ast.Atom) error {
	if !isNamed(op.Op) {
		return nil
	}
	for i, kind := range op.Args[:len(atom.Args)-1] {
		value, ok := words(atom.Args[i+1])
		if ok && kind != "Project" && kind != "Zone" && kind != "Record" && kind != "RecordType" && !hetznerroute.IsPositiveInt64(value) {
			return fmt.Errorf("%s takes the ID of the %s, which is a number, not %q", op.Op, strings.ToLower(kind), value)
		}
	}
	return nil
}

// resource is what the API says about the resource that a request is for.
type resource struct {
	name   string
	labels map[string]string
}

// resourceUnknown reports whether atom is about the name or a label of what c is for, and
// Baxter does not know these. Then an exception for a name can be about c.
func resourceUnknown(clause ast.Clause, atom ast.Atom, c call) bool {
	if name := atom.Predicate.Symbol; name != "resource" && name != "label" || !isGiven(atom) || c.resource.name != "" {
		return false
	}
	if !slices.ContainsFunc([]string{"hcloud", "storage"}, func(service string) bool { return c.op == service }) {
		return false
	}
	if _, args, ok := c.name(); ok && len(args) == 1 {
		return false // it is for none, such as a list or a new server
	}
	// Not if the rule is for other requests.
	return !slices.ContainsFunc(clause.Premises, func(premise ast.Term) bool {
		p, ok := premise.(ast.Atom)
		if !ok || p.Predicate.Symbol != "request" && p.Predicate.Symbol != namedRequest {
			return false
		}
		asked, _, ok := c.askedFor(p)
		if !ok || ruledOut(clause, p, c) {
			return true
		}
		for i := range min(len(asked), len(p.Args)) {
			if text, ok := words(p.Args[i]); ok && asked[i] != "" && text != asked[i] {
				return true
			}
		}
		return false
	})
}

// pathWords is a rule for a method and path in the words of its name.
type pathWords struct {
	op   string
	args []ast.BaseTerm
}

// pathOf returns the name for a rule with a method and a path, if it is about exactly the same
// requests. Otherwise the page shows the method and path.
func pathOf(op string, args []ast.BaseTerm) (pathWords, bool) {
	if len(args) != 3 {
		return pathWords{}, false
	}
	method, ok1 := words(args[1])
	path, ok2 := words(args[2])
	if !ok1 || !ok2 {
		return pathWords{}, false
	}
	name, ids, ok := call{op: op, args: []string{"any", method, path}}.name()
	if !ok {
		return pathWords{}, false
	}
	out := pathWords{op: name, args: []ast.BaseTerm{args[0]}}
	for _, id := range ids[1:] {
		out.args = append(out.args, ast.String(id))
	}
	return out, true
}

// namesForPolicies lists the names. Types with the same actions share a line.
var namesForPolicies = func() string {
	const intro = `Requests to Hetzner also have names. DELETE /v1/servers/7 in the project ci is both of these, and a rule can use either:

    request("hcloud", "ci", "DELETE", "/v1/servers/7")
    request("hcloud.server.delete", "ci", "7")

A name takes the project, and then what is in brackets below. An ID is a number. Write each name out: a variable for the operation is "hcloud" here. For reading everything in a project, use request("hcloud", "ci", "GET").

`
	type group struct{ args, actions []string }
	var kinds []string
	groups := map[string][]group{}
	for _, op := range hetznerroute.Operations {
		if op.Route.Class == hetznerroute.ClassRefused {
			continue
		}
		at := strings.LastIndex(op.Name, ".")
		kind, action, args := op.Name[:at], op.Name[at+1:], strings.Join(op.Args, ", ")
		if groups[kind] == nil {
			kinds = append(kinds, kind)
		}
		i := slices.IndexFunc(groups[kind], func(g group) bool { return strings.Join(g.args, ", ") == args })
		if i < 0 {
			i = len(groups[kind])
			groups[kind] = append(groups[kind], group{args: op.Args})
		}
		groups[kind][i].actions = append(groups[kind][i].actions, action)
	}
	var lines []string
	same := map[string][]string{}
	for _, kind := range kinds {
		var parts []string
		for _, g := range groups[kind] {
			part := strings.Join(g.actions, ", ")
			if len(g.args) > 0 {
				part = "[" + strings.Join(g.args, ", ") + "] " + part
			}
			parts = append(parts, part)
		}
		line := strings.Join(parts, "; ")
		if same[line] == nil {
			lines = append(lines, line)
		}
		same[line] = append(same[line], "`"+kind+"`")
	}
	out := intro
	for _, line := range lines {
		out += "- " + strings.Join(same[line], ", ") + ": " + line + "\n"
	}
	return out
}()
