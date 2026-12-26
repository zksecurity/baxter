package convscope

import (
	"cmp"
	"errors"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/cloudflare"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/decider"
	ghproxy "github.com/zksecurity/baxter/internal/ghproxy/policy"
)

func TestCalls(t *testing.T) {
	for want, req := range map[string]decider.RequestInfo{
		`read acme/widgets`:                                             {Permission: "github:contents:read", Operation: "git.fetch", Target: "acme/widgets"},
		`read acme/infra`:                                               {Permission: "github:issues:read", Operation: "github:issues:read", Target: "acme/infra"},
		`git.push acme/widgets dev`:                                     {Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Branch: "dev"},
		`error: a request is for one operation on one thing`:            {Permission: "github:contents:write", Operation: "github:contents:write", Target: "acme/widgets"},
		`git.delete_branch acme/widgets x`:                              {Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Branch: "x", AllowDelete: true},
		`git.create_tag acme/widgets v1`:                                {Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Tag: "v1"},
		`git.move_tag acme/widgets v1`:                                  {Permission: "github:contents:write", Target: "acme/widgets", Tag: "v1", AllowUpdate: true},
		`git.delete_tag acme/widgets v1`:                                {Permission: "github:contents:write", Operation: "git.delete_tag", Target: "acme/widgets", Tag: "v1", AllowDelete: true},
		`pr.create acme/widgets fix dev`:                                {Permission: "github:pull-requests:write", Operation: "pr.create", Target: "acme/widgets", GitHubTarget: decider.GitHubTarget{Head: "fix", Base: "dev"}},
		`pr.comment acme/widgets 7`:                                     {Permission: "github:pull-requests:write", Operation: "pr.comment", Target: "acme/widgets", GitHubTarget: decider.GitHubTarget{Number: "7"}},
		`run.rerun acme/widgets 7 failed`:                               {Permission: "github:actions:write", Operation: "run.rerun", Target: "acme/widgets", GitHubTarget: decider.GitHubTarget{Number: "7", Jobs: "failed"}},
		`workflow.dispatch acme/widgets 31 main deploy=no%26x&os=linux`: {Permission: "github:actions:write", Operation: "workflow.dispatch", Target: "acme/widgets", Workflow: []byte(`{"id":"31","ref":"main","inputs":{"os":"linux","deploy":"no&x"}}`)},
		`workflow.dispatch acme/widgets 31 main none`:                   {Permission: "github:actions:write", Operation: "workflow.dispatch", Target: "acme/widgets", Workflow: []byte(`{"id":"31","ref":"main"}`)},
		`project.write acme/7`:                                          {Permission: "github:projects:write", Operation: "github:projects:write", Target: "acme/7"},
		`github.api PUT api.github.com/user/repos`:                      {Permission: "github:full", Operation: "PUT api.github.com/user/repos"},
		`sign.tag`:                          {Permission: "sign:tag", Operation: "sign:tag"},
		`ssh.exec staging deploy`:           {Permission: "ssh:staging:deploy:exec", Target: "staging"},
		`ssh.sftp staging deploy`:           {Permission: "ssh:staging:deploy:sftp", Target: "staging"},
		`aws`:                               {Permission: "aws:full", Operation: "aws:full", Target: "123456789012"},
		`aws s3 ListAllMyBuckets us-east-1`: {Permission: "aws:s3:ListAllMyBuckets", Operation: "aws:s3:ListAllMyBuckets", AWSRegion: "us-east-1"},
		`aws lambda CreateEventSourceMapping eu-west-1 arn:q arn:f`: {Permission: "aws:lambda:CreateEventSourceMapping", AWSRegion: "eu-west-1", AWSResource: "arn:q", AWSFunctionARN: "arn:f"},
		`aws s3 GetObject eu-west-1 arn:aws:s3:::a/b`:               {Permission: "aws:s3:GetObject", AWSRegion: "eu-west-1", AWSResource: "arn:aws:s3:::a/b"},
		`cloudflare dns acme.dev`:                                   {Permission: "cloudflare:dns", Target: "acme.dev"},
		`cloudflare workers account`:                                {Permission: "cloudflare:workers", Target: "account"},
		`hcloud.write staging`:                                      {Permission: "hcloud:write", Target: "staging"},
		`hcloud.write staging DELETE /v1/servers/7`:                 {Permission: "hcloud:write", Target: "staging", Method: "DELETE", Path: "/v1/servers/7"},
		`hcloud.write staging POST /v1/x env=ci`:                    {Permission: "hcloud:write", Target: "staging[env=ci]", Method: "POST", Path: "/v1/x"},
		`hcloud.dns prod acme.dev PUT www`:                          {Permission: "hcloud:dns", Target: "prod/acme.dev/www", Method: "PUT"},
		`hcloud.read staging /v1/servers`:                           {Permission: "hcloud:read", Target: "staging", Method: "GET", Path: "/v1/servers"},
		`cloudflare dns acme.dev POST /zones/z/dns_records`:         {Permission: "cloudflare:dns", Target: "acme.dev", Method: "POST", Path: "/zones/z/dns_records"},
		`secret.use metrics https://m.example.com GET /v1/x`:        {Permission: "token:use", Target: "metrics@https://m.example.com", Method: "GET", Path: "/v1/x"},
		`ssh.exec staging deploy uptime`:                            {Permission: "ssh:staging:deploy:exec", Target: "staging", Command: "uptime"},
		`hcloud.dns prod acme.dev`:                                  {Permission: "hcloud:dns", Target: "prod/acme.dev"},
		`storage.dangerous prod`:                                    {Permission: "hetzner:storage:dangerous", Target: "prod"},
		`secret.use metrics https://m.example.com`:                  {Permission: "token:use", Target: "metrics@https://m.example.com"},
		`secret.raw metrics`:                                        {Permission: "token:raw", Target: "metrics"},
		`secret.redeem bxref:stored/x`:                              {Permission: "token:redeem", Target: "bxref:stored/x"},
		`baxter.logs`:                                               {Permission: "gateway:logs"},
		`error: no operation for "hcloud:new "`:                     {Permission: "hcloud:new", Target: "staging"},
		`error: no operation for "new:thing "`:                      {Permission: "new:thing", Target: "x"},
		`error: no operation for "github:issues:write issue.close"`: {Permission: "github:issues:write", Operation: "issue.close", Target: "acme/widgets"},
		`error: secret.redeem does not say on what`:                 {Permission: "token:redeem"},
		`error: the path is not written in the usual way`:           {Permission: "github:full", Operation: "PUT api.github.com/repos/a/b/../c/merge"},
	} {
		c, err := callOf(req)
		got := strings.Join(append([]string{c.op}, c.args...), " ")
		if err != nil {
			got = "error: " + err.Error()
		}
		if got != want {
			t.Errorf("got %q, want %q", got, want)
			continue
		}
		// What a policy cannot name is refused, also to someone who may do everything.
		run := Evaluate(t.Context(), Everything, 1, Facts{}, req)
		if run.Allow != (err == nil) {
			t.Errorf("%s: %+v", want, run)
		}
		if err != nil {
			continue
		}
		// The request that a permission agent reads works as a rule.
		text, err := describeRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		fact, _, _ := strings.Cut(text, "\n")
		if run := Evaluate(t.Context(), "allow() :- "+fact+".", 1, Facts{}, req); !run.Allow {
			t.Errorf("%s: %+v", fact, run)
		}
	}
}

// Every permission that Baxter can grant and every operation of its GitHub proxy has
// an operation here.
func TestEveryPermission(t *testing.T) {
	scopes := &cloudflare.Capability{Scopes: []cloudflare.ScopeInfo{{Name: "dns"}}}
	seen := map[string]bool{}
	check := func(req decider.RequestInfo) {
		c, err := callOf(req)
		if errors.Is(err, errOneThing) {
			return // its operations are below
		}
		if err != nil {
			t.Errorf("%s %s: %v", req.Permission, req.Operation, err)
		}
		seen[c.op] = true
	}
	for _, p := range credservice.PermissionCapabilities(true, scopes) {
		perm := strings.NewReplacer("<box>", "staging", "<account>", "deploy").Replace(p.Permission)
		target := map[string]string{"token:use": "x@https://m.example.com", "hcloud:dns": "prod/acme.dev"}[perm]
		check(decider.RequestInfo{Permission: perm, Operation: perm, Target: cmp.Or(target, "x")})
	}
	for _, op := range []ghproxy.Operation{ghproxy.RunRerun, ghproxy.WorkflowDispatch, ghproxy.IssueCreate, ghproxy.PullRequestCreate, ghproxy.IssueComment,
		ghproxy.PullRequestComment, ghproxy.PullRequestEdit, ghproxy.IssueView, ghproxy.IssueList, ghproxy.PullRequestView, ghproxy.PullRequestList,
		ghproxy.RepositoryView, ghproxy.RepositoryREADME, ghproxy.ReleaseView, ghproxy.RunList, ghproxy.RunView, ghproxy.RunJobs, ghproxy.RunJob,
		ghproxy.RunAnnotations, ghproxy.RunArtifacts, ghproxy.WorkflowView, ghproxy.WorkflowList} {
		check(decider.RequestInfo{Permission: "github:x", Operation: string(op), Target: "acme/widgets", Workflow: []byte(`{"id":"1","ref":"main"}`)})
	}
	// These come from flags of a push, or a mode of SSH.
	for _, op := range []string{"git.delete_branch", "git.create_tag", "git.move_tag", "git.delete_tag", "git.push", "ssh.exec", "ssh.sftp", "github.api"} {
		seen[op] = true
	}
	for _, op := range operations {
		if !seen[op.Op] {
			t.Errorf("no permission leads to %s", op.Op)
		}
	}
	if len(operationByName) != len(operations) {
		t.Error("an operation is there twice")
	}
}

func TestOneThing(t *testing.T) {
	for _, req := range []decider.RequestInfo{
		{Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Branch: "agent/*"},
		{Permission: "github:contents:write", Target: "acme/widgets"},
		{Permission: "github:pull-requests:write", Operation: "github:pull-requests:write", Target: "acme/widgets"},
		{Permission: "github:full", Operation: "github:full"},
		{Permission: "ssh:staging:root", Target: "staging"},
		{Permission: "hcloud:write", Target: "staging[env=ci]"},
		{Permission: "token:use", Target: "https://m.example.com"},
	} {
		if run := Evaluate(t.Context(), Everything, 1, Facts{}, req); run.Allow || run.Error != errOneThing.Error() {
			t.Errorf("%+v", run)
		}
	}
}
