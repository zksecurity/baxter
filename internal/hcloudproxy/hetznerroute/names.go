package hetznerroute

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
)

// Operation is the name that a route has in a policy, such as hcloud.server.delete.
type Operation struct {
	Name  string
	Args  []string // what the IDs of the path stand for, such as Server
	Route Route
}

// Services are the APIs as policies call them.
var Services = map[APIGroup]string{APICloud: "hcloud", APIHetzner: "storage"}

// Operations has each route once, in the order of the tables. The names come from the tables:
// service, type of the resource, and what happens to it.
var Operations = func() []Operation {
	var out []Operation
	for _, routes := range [][]Route{CloudRoutes, HetznerRoutes} {
		for _, r := range routes {
			out = append(out, operationOf(r))
		}
	}
	return out
}()

func operationOf(r Route) Operation {
	segments := strings.Split(strings.TrimPrefix(r.Template, "/"), "/")
	last := segments[len(segments)-1]
	kind, action := r.ResourceType, r.Action
	parent, ofOne := strings.CutSuffix(kind, "_action")
	ofOne = ofOne && len(segments) > 1 && isParam(segments[1]) // /servers/{id}/actions, not /servers/actions
	switch {
	case action != "":
	case r.Method == http.MethodPost:
		action = "create"
	case r.Method == http.MethodPut:
		action = "update"
	case r.Method == http.MethodDelete:
		action = "delete"
	case ofOne && isParam(last):
		kind, action = parent, "get_action"
	case ofOne:
		kind, action = parent, "list_actions"
	case isParam(last):
		action = "get"
	case len(segments) == 1 || last == kind[strings.LastIndex(kind, "_")+1:]+"s":
		action = "list"
	default: // a part of one, such as /servers/{id}/metrics
		action = "get_" + last
	}
	service := Services[r.API]
	op := Operation{Name: service + "." + strings.TrimPrefix(kind, service+"_") + "." + action, Route: r}
	for i, segment := range segments {
		if isParam(segment) {
			op.Args = append(op.Args, argName(segments[:i], segment))
		}
	}
	return op
}

func isParam(segment string) bool { return strings.HasPrefix(segment, "{") }

// argName says what a parameter stands for, by the collection before it.
func argName(before []string, param string) string {
	switch param {
	case "{action_id}":
		return "ActionID"
	case "{rr_name}":
		return "Record"
	case "{rr_type}":
		return "RecordType"
	}
	name := before[len(before)-1]
	if name == "actions" {
		return "ActionID"
	}
	name = cmp.Or(map[string]string{"storage_boxes": "storage_box"}[name], strings.TrimSuffix(name, "s"))
	var out strings.Builder
	for word := range strings.SplitSeq(name, "_") {
		switch word {
		case "ip", "ssh":
			out.WriteString(strings.ToUpper(word))
		case "iso":
			out.WriteString("ISO")
		default:
			out.WriteString(strings.ToUpper(word[:1]) + word[1:])
		}
	}
	return out.String()
}

// NameOf returns the operation of a request with its IDs. path starts with /v1. It is false for
// a request that Baxter has no name for.
func NameOf(api APIGroup, method, path string) (op Operation, ids []string, ok bool) {
	rest, ok := strings.CutPrefix(path, "/v1")
	if !ok {
		return op, nil, false
	}
	m, ok := Default.Match(api, method, rest)
	if !ok {
		return op, nil, false
	}
	i := slices.IndexFunc(Operations, func(o Operation) bool {
		return o.Route.API == api && o.Route.Method == method && o.Route.Template == m.Route.Template
	})
	for _, param := range m.Route.IDParams {
		ids = append(ids, m.Params[param])
	}
	return Operations[i], ids, true
}
