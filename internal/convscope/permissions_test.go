package convscope_test

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"

	"github.com/zksecurity/baxter/internal/cloudflare"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	ghproxy "github.com/zksecurity/baxter/internal/ghproxy/policy"
)

// Every permission that Baxter can grant and every operation of its GitHub proxy has
// an operation here.
func TestEveryPermission(t *testing.T) {
	scopes := &cloudflare.Capability{Scopes: []cloudflare.ScopeInfo{{Name: "dns"}}}
	seen := map[string]bool{}
	check := func(req requestinfo.RequestInfo) {
		op, err := convscope.OperationOf(req)
		if errors.Is(err, convscope.ErrOneThing) {
			return // its operations are below
		}
		if err != nil {
			t.Errorf("%s %s: %v", req.Permission, req.Operation, err)
		}
		seen[op] = true
		// operation(Name) can name each way to read.
		if op == "gh.read" && !strings.Contains(req.Operation, ":") {
			if err := convscope.Check("allow() :- operation(\"" + req.Operation + "\")."); err != nil {
				t.Error(err)
			}
		}
	}
	for _, p := range credservice.PermissionCapabilities(true, scopes) {
		perm := strings.NewReplacer("<box>", "staging", "<account>", "deploy").Replace(p.Permission)
		target := map[string]string{"github:contents:write": "acme/widgets", "token:use": "x@https://m.example.com", "hcloud:dns": "prod/acme.dev"}[perm]
		check(requestinfo.RequestInfo{Permission: perm, Operation: perm, Target: cmp.Or(target, "x")})
	}
	for _, op := range []ghproxy.Operation{ghproxy.RunRerun, ghproxy.WorkflowDispatch, ghproxy.IssueCreate, ghproxy.PullRequestCreate, ghproxy.IssueComment,
		ghproxy.PullRequestComment, ghproxy.PullRequestEdit, ghproxy.IssueView, ghproxy.IssueList, ghproxy.PullRequestView, ghproxy.PullRequestList,
		ghproxy.RepositoryView, ghproxy.RepositoryREADME, ghproxy.ReleaseView, ghproxy.RunList, ghproxy.RunView, ghproxy.RunJobs, ghproxy.RunJob,
		ghproxy.RunAnnotations, ghproxy.RunArtifacts, ghproxy.WorkflowView, ghproxy.WorkflowList} {
		check(requestinfo.RequestInfo{Permission: "github:x", Operation: string(op), Target: "acme/widgets", Workflow: []byte(`{"id":"1","ref":"main"}`)})
	}
	check(requestinfo.RequestInfo{Permission: "github:api", Operation: "GET github.com/acme/widgets.git/info/refs"})
	for _, op := range []string{"gh.pr.state", "gh.pr.merge", "gh.pr.approve", "gh.pr.review", "gh.pr.request_changes"} {
		check(requestinfo.RequestInfo{Permission: "github:pull-requests:write", Operation: op, Target: "acme/widgets", Number: "1"})
	}
	for _, op := range []string{"gh.issue.state", "gh.issue.edit"} {
		check(requestinfo.RequestInfo{Permission: "github:issues:write", Operation: op, Target: "acme/widgets", Number: "1"})
	}
	check(requestinfo.RequestInfo{Permission: "github:projects:list", Target: "acme"})
	check(requestinfo.RequestInfo{Permission: "github:projects:resolve"})
	for _, permission := range []string{secretpolicy.PermTokenStore, secretpolicy.PermTokenList, convscope.PermCatalog} {
		check(requestinfo.RequestInfo{Permission: permission})
	}
	for _, r := range []requestinfo.Kubernetes{{Discovery: true}, {Verb: "list", Resource: "nodes"}, {Namespace: "web", Verb: "get", Resource: "pods", Name: "api"}} {
		check(requestinfo.RequestInfo{Permission: "k8s:api", Target: "prod", Kubernetes: r})
	}
	check(requestinfo.RequestInfo{Permission: "aws:s3:ListAllMyBuckets", AWSRegion: "us-east-1"})
	check(requestinfo.RequestInfo{Permission: "aws:api", AWSService: "iam", AWSRegion: "us-east-1", Method: "POST", Path: "/"})
	// These come from flags of a push, or a mode of SSH.
	for _, op := range []string{"gh.graphql", "git.fetch", "git.delete_branch", "git.create_tag", "git.move_tag", "git.delete_tag", "git.push", "ssh.exec", "ssh.sftp", "gh.api", "cloudflare"} {
		seen[op] = true
	}
	for i, op := range convscope.OperationNames {
		if !seen[op] {
			t.Errorf("no permission leads to %s", op)
		}
		if slices.Contains(convscope.OperationNames[:i], op) {
			t.Errorf("%s is there twice", op)
		}
	}
}
