package convscope

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

func mcpCall(target, arguments string) requestinfo.RequestInfo {
	return requestinfo.RequestInfo{Permission: "mcp:call", Operation: "mcp:call", Target: target, MCPArguments: []byte(arguments)}
}

func TestMCPPolicies(t *testing.T) {
	const create = `allow() :- request("mcp.call", "tracker", "create_issue"), mcp_string("/project", "web"), mcp_int("/priority", P), P >= 2, P < 5, !other().
other() :- mcp_arg(Path, _), Path != "/project", Path != "/priority", Path != "/title".
`
	const labels = `allow() :- request("mcp.call", "tracker", "label"), !bad(). bad() :- mcp_arg(P, V), matches(P, "/labels/[0-9]+"), !good(V). good("\"bug\""). good("\"docs\"").`
	for _, tc := range []struct {
		policy, target, arguments string
		want                      bool
	}{
		{create, "tracker/create_issue", `{"priority":2,"project":"web"}`, true},
		{create, "tracker/create_issue", `{"priority":4,"project":"web","title":"x"}`, true},
		{create, "tracker/create_issue", `{"priority":5,"project":"web"}`, false},
		{create, "tracker/create_issue", `{"priority":"2","project":"web"}`, false},
		{create, "tracker/create_issue", `{"priority":2.5,"project":"web"}`, false},
		{create, "tracker/create_issue", `{"project":"web"}`, false},
		{create, "tracker/create_issue", `{"priority":2,"project":"Web"}`, false},
		{create, "tracker/create_issue", `{"priority":2,"project":["web"]}`, false},
		{create, "tracker/create_issue", `{"priority":2,"project":{"project":"web"}}`, false},
		{create, "tracker/create_issue", `{"admin":true,"priority":2,"project":"web"}`, false},
		{create, "tracker/delete_issue", `{"priority":2,"project":"web"}`, false},
		{create, "other/create_issue", `{"priority":2,"project":"web"}`, false},
		{labels, "tracker/label", `{"labels":["bug","docs"]}`, true},
		{labels, "tracker/label", `{"labels":[]}`, true},
		{labels, "tracker/label", `{"labels":["bug","secret"]}`, false},
		{labels, "tracker/label", `{"labels":["bug",7]}`, false},
		{`allow() :- request("mcp.call", "tracker").`, "tracker/anything", `{}`, true},
		{`allow() :- request("mcp.call", "Tracker", "a").`, "tracker/a", `{}`, true},
		{`allow() :- request("mcp.call", "tracker", "A").`, "tracker/a", `{}`, false},
		{`allow() :- request("mcp.list", "tracker").`, "tracker/a", `{}`, false},
		{`allow(). deny() :- request("mcp.call", "tracker"), mcp_string(_, V), matches(V, "(?i).*secret.*").`, "tracker/a", `{"x":[{"y":"a Secret"}]}`, false},
		{`allow(). deny() :- request("mcp.call", "tracker"), mcp_string(_, V), matches(V, "(?i).*secret.*").`, "tracker/a", `{"x":[{"y":"fine"}]}`, true},
		{`allow() :- request("mcp.call", "tracker", "a"), mcp_arg("/draft", "true").`, "tracker/a", `{"draft":true}`, true},
		{`allow() :- request("mcp.call", "tracker", "a"), mcp_arg("/draft", "true").`, "tracker/a", `{"draft":"true"}`, false},
	} {
		if err := Check(tc.policy); err != nil {
			t.Fatalf("%s: %v", tc.policy, err)
		}
		if run := Evaluate(t.Context(), tc.policy, Facts{}, mcpCall(tc.target, tc.arguments)); run.Allow != tc.want || run.Error != "" {
			t.Errorf("%s %s with\n%s\n%+v", tc.target, tc.arguments, tc.policy, run)
		}
	}
}

func TestMCPNeedsAnExactCall(t *testing.T) {
	for _, req := range []requestinfo.RequestInfo{
		{Permission: "mcp:call", Target: "tracker", MCPArguments: []byte(`{}`)},
		{Permission: "mcp:call", Target: "tracker/a"},
		{Permission: "mcp:call", Target: "tracker/a", MCPArguments: []byte(`[]`)},
		{Permission: "mcp:call", Target: "tracker/a", MCPArguments: []byte(`{"a":1,"a":2}`)},
		{Permission: "mcp:list"},
		{Permission: "mcp:list", Target: "tracker/a"},
		{Permission: "mcp:other", Target: "tracker"},
	} {
		if run := Evaluate(t.Context(), Everything, Facts{}, req); run.Allow || run.Error == "" {
			t.Errorf("%+v", run)
		}
	}
	for _, policy := range []string{
		`allow() :- request("mcp.call", "a/b", "c").`,
		`allow() :- request("mcp.call", "tracker", "create *").`,
		`allow() :- request("mcp.call", "tracker", "a", "b").`,
		`allow() :- request("mcp.call", "tracker"), mcp_int("/n", "5").`,
		`mcp_arg("/a", "1"). allow() :- request("mcp.call", "tracker").`,
		`mcp_string("/a", "x"). allow() :- request("mcp.call", "tracker").`,
	} {
		if err := Check(policy); err == nil {
			t.Errorf("accepted %s", policy)
		}
	}
}

// The permission agent reads the facts that a rule can have.
func TestMCPRequestFacts(t *testing.T) {
	req := mcpCall("tracker/a", `{"n":7,"s":"x\ny"}`)
	op, facts := RequestFacts(req)
	want := `request("mcp.call", "tracker", "a")
mcp_arg("/n", "7")
mcp_int("/n", 7)
mcp_arg("/s", "\"x\\ny\"")
mcp_string("/s", "x\ny")`
	if op != "mcp.call" || facts != want {
		t.Errorf("%s\n%s", op, facts)
	}
	rule := "allow() :- " + strings.ReplaceAll(facts, "\n", ", ") + "."
	if run := Evaluate(t.Context(), rule, Facts{}, req); !run.Allow {
		t.Errorf("%s\n%+v", rule, run)
	}
}

// The rules in the documentation do what it says.
func TestMCPDocs(t *testing.T) {
	read := func(name string) string {
		raw, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	l, err := NewLibrary(map[string]string{"mcp_create_issue.dl": read("examples/policies/mcp_create_issue.dl")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	helper, err := l.Expand(`mcp_create_issue("tracker", "web").`)
	if err != nil {
		t.Fatal(err)
	}
	policies := map[string]string{"helper": helper}
	blocks := regexp.MustCompile("(?s)```(?:prolog|datalog|yaml)\n(.*?)```")
	for _, name := range []string{"docs/mcp.md", "internal/docs/content/mcp.md", "skill/references/mcp.md"} {
		for _, block := range blocks.FindAllStringSubmatch(read(name), -1) {
			text := block[1]
			if _, policy, ok := strings.Cut(text, "policy: |\n"); ok {
				text = policy
			}
			if !strings.Contains(text, "allow() :-") {
				continue
			}
			if err := Check(text); err != nil {
				t.Errorf("%s: %v\n%s", name, err, text)
			}
			if strings.Contains(text, "create_issue") {
				policies[name] = text
			}
		}
	}
	if len(policies) != 4 {
		t.Fatalf("found %d policies", len(policies))
	}
	for name, policy := range policies {
		for arguments, want := range map[string]bool{
			`{"priority":3,"project":"web","title":"x"}`:             name == "docs/mcp.md",
			`{"project":"web","title":"x"}`:                          name != "docs/mcp.md",
			`{"priority":2,"project":"web","title":"x"}`:             false,
			`{"project":"ops","title":"x"}`:                          false,
			`{"assignee":"y","priority":3,"project":"web"}`:          false,
			`{"priority":3,"project":"web","title":"x","z":{"a":1}}`: false,
		} {
			run := Evaluate(t.Context(), policy, Facts{}, mcpCall("tracker/create_issue", arguments))
			if run.Allow != want || run.Error != "" {
				t.Errorf("%s: %s: %t %s", name, arguments, run.Allow, run.Error)
			}
		}
	}
}
