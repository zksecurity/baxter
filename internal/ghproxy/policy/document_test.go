package policy_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
)

func fieldRequest(t *testing.T, req policy.Request) requestinfo.RequestInfo {
	t.Helper()
	doc, err := policy.PlanDocument(req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(doc.Checks)
	if err != nil {
		t.Fatal(err)
	}
	return requestinfo.RequestInfo{Permission: githubpolicy.PermGraphQL, Operation: "gh.graphql", GraphQL: data}
}

func TestGraphQLPolicySelection(t *testing.T) {
	const list = `allow() :- request("gh.graphql", "query", "repositoryOwner.repositories.nodes.name"),
	graphql_string("repositoryOwner", "login", "acme"),
	graphql_arg("repositoryOwner.repositories", "ownerAffiliations", "[\"OWNER\"]").`
	const selectName = `repositoryOwner(login:"acme"){repositories(ownerAffiliations:OWNER){nodes{name}}}`
	for _, tc := range []struct{ name, query, policy, refused string }{
		{"allowed", "{" + selectName + "}", list, ""},
		{"default and alias", `query($name:String!="acme"){alias:repositoryOwner(login:$name){repositories(ownerAffiliations:[OWNER]){nodes{name}}}}`, list, ""},
		{"different owner", "{one:" + selectName + " two:" + strings.Replace(selectName, "acme", "other", 1) + "}", list, "repositoryOwner.repositories.nodes.name"},
		{"different affiliations", "{one:" + selectName + " two:" + strings.Replace(selectName, "OWNER", "[OWNER,COLLABORATOR]", 1) + "}", list, "repositoryOwner.repositories.nodes.name"},
		{"additional field", "{" + selectName + " viewer{login}}", list, "viewer.login"},
		{"aliased sibling", `{viewer{login alias:email}}`, `allow() :- request("gh.graphql", "query", "viewer.login").`, "viewer.email"},
		{"conditional field", `{viewer{login email @skip(if:true)}}`, `allow() :- request("gh.graphql", "query", "viewer.login").`, "viewer.email"},
		{"fragment type", `{node(id:"1"){...R ...on Gist{name}}} fragment R on Repository{name}`, `allow() :- request("gh.graphql", "query", "node.<Repository>.name").`, "node.<Gist>.name"},
		{"query cannot write", `mutation{addStar(input:{starrableId:"R"}){clientMutationId}}`, `allow() :- request("gh.graphql","query").`, "addStar"},
		{"mutation itself", `mutation{... on Mutation{addStar(input:{starrableId:"R"}){clientMutationId}}}`, `allow() :- request("gh.graphql","mutation","<Mutation>.addStar.clientMutationId").`, "<Mutation>.addStar"},
		{"mutation result", `mutation{addStar(input:{starrableId:"R"}){clientMutationId}}`, `allow() :- request("gh.graphql","mutation","addStar").`, "addStar.clientMutationId"},
		{"future mutation", `mutation{futureMutation(id:"M"){result}}`, `allow() :- request("gh.graphql","mutation",F), matches(F,"futureMutation([.]result)?"),graphql_string("futureMutation","id","M").`, ""},
		{"parent denial", `{viewer{repositories(first:1){nodes{name}}}}`, `allow(). deny() :- request("gh.graphql","query","viewer.repositories").`, "viewer.repositories.nodes.name"},
		{"typed parent denial", `{node(id:"1"){...on Repository{issues(first:5){totalCount}}}}`, `allow(). deny() :- request("gh.graphql","query","node.<Repository>.issues").`, "node.<Repository>.issues.totalCount"},
		{"untyped parent denial with argument", `{node(id:"1"){...on Repository{issues(first:5){totalCount}}}}`, `allow(). deny() :- request("gh.graphql","query","node.issues"), graphql_arg("node.issues","first","5").`, "node.<Repository>.issues.totalCount"},
		{"raw endpoint denial", `{viewer{login}}`, `allow(). deny() :- request("gh.api","POST","api.github.com/graphql").`, "viewer.login"},
		{"independent account", `{viewer{login}}`, `allow(). deny() :- request("gh.read","acme/private").`, ""},
		{"repository deny", `{node(id:"R"){... on Repository{name}}}`, `allow(). deny() :- request("gh.read","acme/private").`, "node.<Repository>.name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := convscope.Check(tc.policy); err != nil {
				t.Fatal(err)
			}
			req := fieldRequest(t, policy.Request{Query: tc.query})
			run := convscope.Evaluate(t.Context(), tc.policy, convscope.Facts{}, req)
			if run.Error != "" || run.Allow != (tc.refused == "") || run.RefusedField != tc.refused {
				t.Errorf("want refusal %q; allowed %v, refused %q, err %q", tc.refused, run.Allow, run.RefusedField, run.Error)
			}
		})
	}
}

func TestGraphQLCanonicalDocument(t *testing.T) {
	req := policy.Request{
		Query: `query Unused($private:String!){search(query:$private){id}}
			query Selected($id:ID!){project:node(id:$id){...RepoData}}
			fragment RepoData on Repository {title:name}
			fragment Secret on Repository {issues(first:5){totalCount}}`,
		OperationName: "Selected", Variables: map[string]any{"id": "test-ref", "private": "should-be-dropped"},
	}
	plan, err := policy.PlanDocument(req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plan.Request.Query, "Unused") || strings.Contains(plan.Request.Query, "Secret") || len(plan.Request.Variables) != 1 || plan.Request.Variables["id"] != "test-ref" {
		t.Fatalf("unselected data forwarded: %+v", plan.Request)
	}
	if len(plan.Checks.Selections) != 1 || plan.Checks.Selections[0].Path != "node.<Repository>.name" || strings.Contains(plan.Checks.Summary(), "test-ref") {
		t.Fatalf("wrong selection or private audit data: %+v", plan.Checks)
	}
	for _, q := range []string{
		`{r:repository(owner:"acme",name:"widgets"){issues(last:10){totalCount}}}`,
		`{repository(owner:"acme",name:"widgets") @include(if:true){name}}`,
		`{repository(owner:"acme",name:"widgets"){issues(last:10){totalCount}}}`,
		`{repository(owner:"acme",name:"widgets"){futureField}}`,
	} {
		request := policy.Request{Query: q}
		if _, err := policy.PlanGraphQL(request); !policy.CanPlanDocument(err) {
			t.Errorf("valid query shape cannot enter Datalog: %v", err)
		}
		doc, err := policy.PlanDocument(request)
		if err != nil || !strings.Contains(doc.Request.Query, "followRenames: false") {
			t.Errorf("slug query was not constrained: %+v %v", doc, err)
		}
	}
	for _, query := range []string{
		`subscription {watch}`,
		`{viewer{a:id ...Bad}} fragment Bad on User {...Bad}`,
		`query Q{viewer{login}} query Other{viewer{id}}`,
		`{repository(owner:"acme",name:"widgets",followRenames:true){name}}`,
		`query Q{node(id:$x){id}}`,
		`query{node(id:"1",id:"2"){id}}`,
		`mutation{op(input:{id:1,id:2}){status}}`,
		`query{viewer{login @unsupported}}`,
	} {
		if _, err := policy.PlanDocument(policy.Request{Query: query}); err == nil {
			t.Errorf("accepted %s", query)
		}
	}
}

func TestGraphQLInputStoredOnce(t *testing.T) {
	req := policy.Request{Query: `mutation Write($body:String!){updateItem(body:$body){id title body createdAt updatedAt}}`, Variables: map[string]any{"body": strings.Repeat("x", 64<<10)}}
	doc, err := policy.PlanDocument(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Checks.Arguments) != 1 || len(doc.Checks.Selections) != 6 {
		t.Fatalf("argument count %d, selections %d", len(doc.Checks.Arguments), len(doc.Checks.Selections))
	}
	for _, s := range doc.Checks.Selections {
		if len(s.Arguments) != 1 || s.Arguments[0] != 0 {
			t.Errorf("lost input for %s", s.Path)
		}
	}
	req.Variables["body"] = strings.Repeat("x", requestinfo.MaxGraphQLBytes)
	if _, err := policy.PlanDocument(req); !errors.Is(err, policy.ErrDocumentTooLarge) {
		t.Fatalf("oversize input: %v", err)
	}
}

func TestGraphQLRequestFactsKeepSharedArgumentsOnce(t *testing.T) {
	id := strings.Repeat("x", 16000)
	req := fieldRequest(t, policy.Request{
		Query:     `query($first:ID!){a:node(id:$first){id name} b:node(id:"second"){name}}`,
		Variables: map[string]any{"first": id},
	})
	op, facts := convscope.RequestFacts(req)
	if op != "gh.graphql" || strings.Count(facts, id) != 2 || !strings.Contains(facts, `"node.name") # arguments 1`) || !strings.Contains(facts, `"node.name") # arguments 2`) {
		t.Errorf("shared arguments should be shown once as JSON and once as strings, with separate alias bindings (%d bytes)", len(facts))
	}
}
