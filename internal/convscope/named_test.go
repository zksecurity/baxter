package convscope

import (
	"fmt"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerroute"
)

func hetzner(request string) requestinfo.RequestInfo {
	method, path, _ := strings.Cut(request, " ")
	perm := "hcloud:write"
	if method == "GET" {
		perm = "hcloud:read"
	}
	return requestinfo.RequestInfo{Permission: perm, Target: "ci", Method: method, Path: path}
}

// A request has its method and path, and a name on top of them. Either can allow or deny it.
func TestNamedRequests(t *testing.T) {
	const (
		del  = "DELETE /v1/servers/7"
		get  = "GET /v1/servers/7"
		list = "GET /v1/servers"
		new  = "DELETE /v1/gadgets/7" // no route of the table
		all  = ""                     // everything in the project
	)
	for _, tc := range []struct {
		policy, request string
		want            string
	}{
		{`allow() :- request("hcloud", "ci", "DELETE", "/v1/servers/7").`, del, "allow"},
		{`allow() :- request("hcloud.server.delete", "ci", "7").`, del, "allow"},
		{`allow() :- request("hcloud.server.delete", "ci", "8").`, del, ""},
		{`allow() :- request("hcloud.server.delete", "prod", "7").`, del, ""},
		{`allow() :- request("hcloud.server.delete", "ci").`, del, "allow"},
		{`allow() :- request("hcloud.server.delete").`, del, "allow"},
		{`allow() :- request("hcloud.server.delete", "CI", _).`, del, "allow"},
		{`allow() :- request(Op, "ci", "7"), Op = "hcloud.server.delete".`, del, "allow"},
		{`allow() :- request("hcloud.server.delete", "ci").`, all, ""}, // it is only a part

		// Nobody gets around a deny in the other form.
		{`allow() :- request("hcloud.server.delete", "ci"). deny() :- request("hcloud", "ci", "DELETE").`, del, "deny"},
		{`allow() :- request("hcloud.server.delete", "ci"). deny() :- request("hcloud", "ci", M), M != "GET".`, del, "deny"},
		{`allow() :- request("hcloud", "ci"). deny() :- request("hcloud.server.delete", "ci", "7").`, del, "deny"},
		{`allow() :- request("hcloud", "ci"). deny() :- request("hcloud.server.delete", "ci", S), matches(S, "7|8").`, del, "deny"},
		{`allow() :- request("hcloud", "ci"). deny() :- request("hcloud.server.delete", "ci", "7").`, get, "allow"},
		{`allow() :- request("hcloud", "ci"), !never(). never() :- request("hcloud.server.delete", "ci").`, del, ""},
		{`allow() :- request("hcloud", "ci"), !request("hcloud.server.delete", "ci", "7").`, del, ""},

		// A request for everything includes what a name denies.
		{`allow() :- request("hcloud", "ci"). deny() :- request("hcloud.server.delete", "ci", "7").`, all, "deny some"},
		{`allow() :- request("hcloud", "ci"). deny() :- request("hcloud.server.delete").`, all, "deny some"},
		{`allow() :- request("hcloud", "ci"). deny() :- request("hcloud.server.delete", "prod").`, all, "allow"},
		{`allow() :- request("hcloud", "ci"). deny() :- request("storage.box.delete", "ci").`, all, "allow"},
		{`allow() :- request("hcloud", "ci"), !never(). never() :- request("hcloud.server.delete", "ci").`, all, ""},

		// A rule from before the names is about the same as then.
		{`allow() :- request(Op), Op != "hcloud".`, del, ""},
		{`allow() :- request(Op), !matches(Op, "hcloud|storage").`, del, ""},
		{`allow() :- request("hcloud"), n(1). n(C) :- request(Op) |> do fn:group_by(), let C = fn:count().`, del, "allow"},
		{`allow() :- request("hcloud", "ci"), !other(). other() :- request(Op), Op != "hcloud".`, del, "allow"},
		{`deny() :- request(_, "ci", "7"). allow() :- request("hcloud", "ci").`, del, "allow"},

		// Without a name there is only the method and path.
		{`allow() :- request("hcloud", "ci", "DELETE", "/v1/gadgets/7").`, new, "allow"},
		{`allow() :- request("hcloud", "ci"). deny() :- request("hcloud", "ci", "DELETE").`, new, "deny"},
		{`allow() :- request("hcloud", "ci"). deny() :- request("hcloud.server.delete", "ci").`, new, "allow"},
		{`allow() :- request("hcloud.server.delete").`, new, ""},

		{`allow() :- request("hcloud", "ci", "GET").`, list, "allow"},
		{`allow() :- request("hcloud.server.list", "ci").`, list, "allow"},
		{`allow() :- request("hcloud.server.list", "ci").`, get, ""},
	} {
		if err := Check(strings.ReplaceAll(tc.policy, `!request("hcloud.server.delete", "ci", "7")`, "1 = 1")); err != nil && !strings.Contains(tc.policy, `"CI"`) {
			t.Errorf("%s: %v", tc.policy, err)
		}
		run := Evaluate(t.Context(), tc.policy, 1, Facts{}, hetzner(tc.request))
		got := ""
		switch {
		case run.Allow:
			got = "allow"
		case run.Deny:
			got = "deny"
		case run.DeniesSome:
			got = "deny some"
		}
		if got != tc.want || run.Error != "" {
			t.Errorf("%s\n%q: got %q, want %q (%s)", tc.policy, tc.request, got, tc.want, run.Error)
		}
	}
}

// For each route, the name and the method and path are the same rule.
func TestNamesAndPaths(t *testing.T) {
	for _, op := range hetznerroute.Operations {
		args := []string{"ci"}
		for i := range op.Args {
			args = append(args, fmt.Sprint(7+i))
		}
		c := call{op: op.Name, args: args}.raw()
		req := requestinfo.RequestInfo{Permission: "hcloud:write", Target: "ci", Method: c.arg(1), Path: c.arg(2)}
		if c.op == "storage" {
			req.Permission = "hetzner:storage:write"
		}
		named := fmt.Sprintf(`request(%q, "%s")`, op.Name, strings.Join(args, `", "`))
		raw := fmt.Sprintf(`request(%q, "%s")`, c.op, strings.Join(c.args, `", "`))
		for _, policy := range []string{"allow() :- " + named + ".", "allow() :- " + raw + "."} {
			if err := Check(policy); err != nil {
				t.Errorf("%s: %v", policy, err)
			}
			if !Evaluate(t.Context(), policy, 1, Facts{}, req).Allow {
				t.Errorf("%s does not allow %s %s", policy, req.Method, req.Path)
			}
		}
		for _, policy := range []string{"allow(). deny() :- " + named + ".", "allow(). deny() :- " + raw + "."} {
			if run := Evaluate(t.Context(), policy, 1, Facts{}, req); run.Allow || !run.Deny {
				t.Errorf("%s does not deny %s %s", policy, req.Method, req.Path)
			}
			req := req
			req.Method, req.Path = "", ""
			if run := Evaluate(t.Context(), policy, 1, Facts{}, req); run.Allow || !run.DeniesSome {
				t.Errorf("%s allows the whole project", policy)
			}
		}
		a, err1 := Describe("allow() :- "+named+".", "")
		b, err2 := Describe("allow() :- "+raw+".", "")
		if err1 != nil || err2 != nil || a[0].Action != b[0].Action || a[0].Object != b[0].Object || a[0].Action == "API" {
			t.Errorf("%s is %+v and %+v", op.Name, a, b)
		}
	}
}

func TestNamesThatCannotMatch(t *testing.T) {
	for policy, want := range map[string]string{
		`allow() :- request("hcloud.server.destroy", "ci").`:                    "there is no operation",
		`allow() :- request("hcloud.server", "ci", "delete").`:                  "write the whole name, such as request(\"hcloud.server.list\", Project)",
		`allow() :- request("hcloud.server.delete", "ci", "web-1").`:            "takes the ID of the server",
		`allow() :- request("hcloud.server.create", "ci", "7").`:                "takes 1 argument, not 2",
		`allow() :- request("hcloud"), request("hcloud.server.delete").`:        "write two rules",
		`allow() :- request(Op, "a/b"), Op != "hcloud.server.delete".`:          "a variable for the operation never has this name",
		`allow() :- request(Op), !bad(Op). bad("hcloud.server.delete").`:        "a variable for the operation never has this name",
		`allow() :- request(Op), matches(Op, "hcloud\\.server\\..*").`:          "no op matches",
		`allow() :- named_request("hcloud.server.delete").`:                     "write hcloud.server.delete as request",
		`named_request("x"). allow() :- request("hcloud.server.delete", "ci").`: "no operation",
	} {
		if err := Check(policy); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", policy, err)
		}
	}
}

// The name of a server is known only if Baxter looked it up. An exception for a name also counts
// when it is not.
func TestResourceNames(t *testing.T) {
	const allow = `allow() :- request("hcloud", "ci", "GET"). allow() :- request("hcloud.server.delete", "ci"), resource("web-1"). `
	const deny = `allow() :- request("hcloud", "ci"). deny() :- request("hcloud.server.delete", "ci"), resource("db"). `
	const label = `allow() :- request("hcloud", "ci"). deny() :- request("hcloud", "ci", "DELETE"), label("env", "prod"). `
	for _, tc := range []struct {
		policy, request, name string
		labels                map[string]string
		want                  bool
	}{
		{allow, "DELETE /v1/servers/7", "web-1", nil, true},
		{allow, "DELETE /v1/servers/7", "db", nil, false},
		{allow, "DELETE /v1/servers/7", "", nil, false},
		{deny, "DELETE /v1/servers/7", "db", nil, false},
		{deny, "DELETE /v1/servers/7", "web-1", nil, true},
		{deny, "DELETE /v1/servers/7", "", nil, false},
		{deny, "GET /v1/servers/7", "", nil, true},
		{deny, "POST /v1/servers", "", nil, true},
		{deny, "", "", nil, false},
		{label, "DELETE /v1/servers/7", "x", map[string]string{"env": "prod"}, false},
		{label, "DELETE /v1/servers/7", "x", map[string]string{"env": "ci"}, true},
		{label, "DELETE /v1/servers/7", "", nil, false},
		{label, "GET /v1/servers/7", "", nil, true},
	} {
		req := hetzner(tc.request)
		req.ResourceName, req.ResourceLabels = tc.name, tc.labels
		if run := Evaluate(t.Context(), tc.policy, 1, Facts{}, req); run.Allow != tc.want || run.Error != "" {
			t.Errorf("%s\n%s %q %v: %+v", tc.policy, tc.request, tc.name, tc.labels, run)
		}
	}
}
