package convscope

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

func TestCalls(t *testing.T) {
	for want, req := range map[string]requestinfo.RequestInfo{
		`git.fetch github.com/acme/widgets`:                                  {Permission: "github:contents:read", Operation: "git.fetch", Target: "acme/widgets"},
		`gh.read acme/infra`:                                                 {Permission: "github:issues:read", Operation: "github:issues:read", Target: "acme/infra"},
		`git.push github.com/acme/widgets dev`:                               {Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Branch: "dev"},
		`error: a request is for one operation on one thing`:                 {Permission: "github:contents:write", Operation: "github:contents:write", Target: "acme/widgets"},
		`git.delete_branch github.com/acme/widgets x`:                        {Permission: "github:contents:write", Operation: "git.delete_branch", Target: "acme/widgets", Branch: "x", AllowDelete: true},
		`git.create_tag github.com/acme/widgets v1`:                          {Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Tag: "v1"},
		`git.move_tag github.com/acme/widgets v1`:                            {Permission: "github:contents:write", Operation: "git.move_tag", Target: "acme/widgets", Tag: "v1", AllowUpdate: true},
		`git.delete_tag github.com/acme/widgets v1`:                          {Permission: "github:contents:write", Operation: "git.delete_tag", Target: "acme/widgets", Tag: "v1", AllowDelete: true},
		`gh.pr.create acme/widgets fix dev`:                                  {Permission: "github:pull-requests:write", Operation: "gh.pr.create", Target: "acme/widgets", GitHubTarget: requestinfo.GitHubTarget{Head: "fix", Base: "dev"}},
		`gh.pr.comment acme/widgets 7`:                                       {Permission: "github:pull-requests:write", Operation: "gh.pr.comment", Target: "acme/widgets", GitHubTarget: requestinfo.GitHubTarget{Number: "7"}},
		`gh.run.rerun acme/widgets 7 failed`:                                 {Permission: "github:actions:write", Operation: "gh.run.rerun", Target: "acme/widgets", GitHubTarget: requestinfo.GitHubTarget{Number: "7", Jobs: "failed"}},
		`gh.workflow.dispatch acme/widgets 31 main deploy=no%26x&os=linux`:   {Permission: "github:actions:write", Operation: "gh.workflow.dispatch", Target: "acme/widgets", Workflow: []byte(`{"id":"31","ref":"main","inputs":{"os":"linux","deploy":"no&x"}}`)},
		`gh.workflow.dispatch acme/widgets 31 main none`:                     {Permission: "github:actions:write", Operation: "gh.workflow.dispatch", Target: "acme/widgets", Workflow: []byte(`{"id":"31","ref":"main"}`)},
		`gh.project.write acme/7`:                                            {Permission: "github:projects:write", Operation: "github:projects:write", Target: "acme/7"},
		`git.https GET github.com/acme/widgets.git/info/refs`:                {Permission: "github:api", Operation: "GET github.com/acme/widgets.git/info/refs"},
		`gh.api PUT api.github.com/user/repos`:                               {Permission: "github:api", Operation: "PUT api.github.com/user/repos"},
		`sign.tag`:                                                           {Permission: "sign:tag", Operation: "sign:tag"},
		`ssh.exec staging deploy`:                                            {Permission: "ssh:staging:deploy:exec", Target: "staging"},
		`ssh.sftp staging deploy`:                                            {Permission: "ssh:staging:deploy:sftp", Target: "staging"},
		`aws s3 ListAllMyBuckets us-east-1`:                                  {Permission: "aws:s3:ListAllMyBuckets", Operation: "aws:s3:ListAllMyBuckets", AWSRegion: "us-east-1"},
		`aws lambda CreateEventSourceMapping eu-west-1 arn:q arn:f`:          {Permission: "aws:lambda:CreateEventSourceMapping", AWSRegion: "eu-west-1", AWSResource: "arn:q", AWSFunctionARN: "arn:f"},
		`aws s3 GetObject eu-west-1 arn:aws:s3:::a/b`:                        {Permission: "aws:s3:GetObject", AWSRegion: "eu-west-1", AWSResource: "arn:aws:s3:::a/b"},
		`aws.api dynamodb eu-west-1 POST / GetItem`:                          {Permission: "aws:api", Operation: "POST dynamodb.eu-west-1.amazonaws.com", AWSService: "dynamodb", AWSRegion: "eu-west-1", Method: "POST", Path: "/", AWSAction: "GetItem"},
		`aws.api cloudfront us-east-1 GET /2020-05-31/distribution?Marker=x`: {Permission: "aws:api", AWSService: "cloudfront", AWSRegion: "us-east-1", Method: "GET", Path: "/2020-05-31/distribution?Marker=x"},
		`cloudflare account GET /client/v4/accounts/a/workers/scripts`:       {Permission: "cloudflare:workers", Target: "account", Method: "GET", Path: "/client/v4/accounts/a/workers/scripts"},
		`hcloud staging`:                                                     {Permission: "hcloud:write", Target: "staging"},
		`hcloud staging DELETE /v1/servers/7`:                                {Permission: "hcloud:write", Target: "staging", Method: "DELETE", Path: "/v1/servers/7"},
		`hcloud staging POST /v1/x`:                                          {Permission: "hcloud:write", Target: "staging[env=ci]", Method: "POST", Path: "/v1/x"},
		`hcloud prod PUT /v1/zones/acme.dev/rrsets/www/A`:                    {Permission: "hcloud:dns", Target: "prod/acme.dev/www", Method: "PUT", Path: "/v1/zones/acme.dev/rrsets/www/A"},
		`hcloud staging GET /v1/servers`:                                     {Permission: "hcloud:read", Target: "staging", Method: "GET", Path: "/v1/servers"},
		`cloudflare acme.dev POST /zones/z/dns_records`:                      {Permission: "cloudflare:dns", Target: "acme.dev", Method: "POST", Path: "/zones/z/dns_records"},
		`secret.use metrics https://m.example.com GET /v1/x`:                 {Permission: "token:use", Target: "metrics@https://m.example.com", Method: "GET", Path: "/v1/x"},
		`ssh.exec staging deploy uptime`:                                     {Permission: "ssh:staging:deploy:exec", Target: "staging", Command: "uptime"},
		`hcloud prod`:                                                        {Permission: "hcloud:dns", Target: "prod/acme.dev"},
		`storage prod`:                                                       {Permission: "hetzner:storage:dangerous", Target: "prod"},
		`secret.use metrics https://m.example.com`:                           {Permission: "token:use", Target: "metrics@https://m.example.com"},
		`secret.raw metrics`:                                                 {Permission: "token:raw", Target: "metrics"},
		`secret.redeem bxref:stored/brisk-otter/1`:                           {Permission: "token:redeem", Target: "bxref:stored/brisk-otter/1"},
		`baxter.logs`:                                               {Permission: "gateway:logs"},
		`baxter.logs bright-fern`:                                   {Permission: "gateway:logs", Target: "bright-fern"},
		`error: no operation for "hcloud:new "`:                     {Permission: "hcloud:new", Target: "staging"},
		`error: no operation for "new:thing "`:                      {Permission: "new:thing", Target: "x"},
		`error: no operation for "github:issues:write issue.close"`: {Permission: "github:issues:write", Operation: "issue.close", Target: "acme/widgets"},
		`error: secret.redeem does not say on what`:                 {Permission: "token:redeem"},
		`error: the path is not written in the usual way`:           {Permission: "github:api", Operation: "PUT api.github.com/repos/a/b/../c/merge"},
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
		run := Evaluate(t.Context(), Everything, Facts{}, req)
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
		if run := Evaluate(t.Context(), "allow() :- "+fact+".", Facts{}, req); !run.Allow {
			t.Errorf("%s: %+v", fact, run)
		}
	}
}

func TestLogScope(t *testing.T) {
	for _, tt := range []struct {
		policy          string
		all, own, other bool
	}{
		{`allow() :- request("baxter.logs", "bright-fern").`, false, true, false},
		{`allow() :- request("baxter.logs", A), matches(A, "{agent}").`, false, true, false},
		{`allow() :- request("baxter.logs").`, true, true, true},
		{`allow() :- request("baxter.logs"). deny() :- request("baxter.logs", "bright-fern").`, false, false, true},
		{`allow() :- request("baxter.logs"), !hidden(). hidden() :- request("baxter.logs", "bright-fern").`, false, false, true},
	} {
		if err := Check(tt.policy); err != nil {
			t.Fatalf("%s: %v", tt.policy, err)
		}
		for agent, want := range map[string]bool{"": tt.all, "bright-fern": tt.own, "bright-fern-2": tt.other} {
			req := requestinfo.RequestInfo{Permission: "gateway:logs", Target: agent}
			run := Evaluate(t.Context(), tt.policy, Facts{Agent: "bright-fern"}, req)
			if run.Error != "" || run.Allow != want {
				t.Errorf("agent %q, want allow %t: %+v", agent, want, run)
			}
		}
	}
}

func TestWorkflowRefs(t *testing.T) {
	for ref, want := range map[string]string{
		"main":                      "main",
		"refs/heads/main":           "main",
		"refs/tags/main":            "refs/tags/main",
		"refs/heads/refs/tags/main": "refs/heads/refs/tags/main",
		"refs/heads/refs/heads/x":   "refs/heads/refs/heads/x",
		"refs/heads/refs":           "refs",
	} {
		c, err := callOf(requestinfo.RequestInfo{Permission: "github:actions:write", Operation: "gh.workflow.dispatch", Target: "acme/widgets", Workflow: []byte(`{"id":"31","ref":"` + ref + `"}`)})
		if err != nil || c.arg(2) != want {
			t.Errorf("%s: %q, want %q (%v)", ref, c.arg(2), want, err)
		}
	}
}

func TestOneThing(t *testing.T) {
	for _, req := range []requestinfo.RequestInfo{
		{Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Branch: "agent/*"},
		{Permission: "github:contents:write", Target: "acme/widgets"},
		{Permission: "github:pull-requests:write", Operation: "github:pull-requests:write", Target: "acme/widgets"},
		{Permission: "github:api", Operation: "github:api"},
		{Permission: "cloudflare:waf", Target: "acme.dev"},
		{Permission: "ssh:staging:root", Target: "staging"},
		{Permission: "token:use", Target: "https://m.example.com"},
	} {
		if run := Evaluate(t.Context(), Everything, Facts{}, req); run.Allow || run.Error != errOneThing.Error() {
			t.Errorf("%+v", run)
		}
	}
}

func TestGitRepositoryIdentity(t *testing.T) {
	const policy = `
allow() :- request("gh.read", "acme/widgets").
allow() :- request("git.fetch", "github.com/Acme/Widgets").
allow() :- request("git.push", "git.example/Group/Widgets", "dev").
allow() :- request("git.fetch", R), matches(R, "git[.]example/Group/.*").
allow() :- request("git.push", R, "main"), matches(R, "github[.]com/Acme/Widgets").
`
	if err := Check(policy); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		perm, operation, target, branch string
		want                            bool
	}{
		{"github:contents:read", "git.fetch", "Acme/Widgets", "", true},
		{"github:contents:write", "git.push", "Acme/Widgets", "main", true},
		{"github:contents:write", "git.push", "Acme/Widgets", "dev", false},
		{"git:push", "git.push", "git.example/Group/Widgets", "dev", true},
		{"git:push", "git.push", "git.example/group/widgets", "dev", true},
		{"git:push", "git.push", "other.example/Group/Widgets", "dev", false},
		{"git:fetch", "git.fetch", "git.example/Group/Widgets", "", true},
		{"git:fetch", "git.fetch", "git.example/group/Widgets", "", true},
		{"git:fetch", "git.fetch", "git.example/acme/widgets", "", false},
	} {
		req := requestinfo.RequestInfo{Permission: tc.perm, Operation: tc.operation, Target: tc.target, Branch: tc.branch}
		if run := Evaluate(t.Context(), policy, Facts{}, req); run.Error != "" || run.Allow != tc.want {
			t.Errorf("%+v: allowed %t, error %s", tc, run.Allow, run.Error)
		}
	}
	for _, p := range []string{
		`allow() :- request("git.push", "acme/widgets", "main").`,
		`allow() :- request("git.fetch", "host/../repo").`,
		`deny() :- request("git.fetch","github.com/acme/widgets.git").`,
		`allow() :- request("gh.read", "github.com/acme/widgets").`,
		`allow() :- request("read", "acme/widgets").`,
		`allow() :- request("pr.create", "acme/widgets").`,
	} {
		if err := Check(p); err == nil {
			t.Errorf("accepted ambiguous or obsolete policy: %s", p)
		}
	}
	for _, tc := range []struct{ op, rule string }{
		{"git.fetch", `allow() :- request("gh.read", "acme/widgets").`},
		{"gh.repo.view", `allow() :- request("git.fetch", "github.com/acme/widgets").`},
	} {
		req := requestinfo.RequestInfo{Permission: "github:contents:read", Operation: tc.op, Target: "acme/widgets"}
		if run := Evaluate(t.Context(), tc.rule, Facts{}, req); run.Allow || run.Error != "" {
			t.Errorf("%s unexpectedly covered %s: %+v", tc.rule, tc.op, run)
		}
	}
}

func TestRepositoryDenialsUseCanonicalNames(t *testing.T) {
	for _, tc := range []struct{ op, target, pattern string }{
		{"git.fetch", "github.com/acme/widgets", "github[.]com/Acme/.*"},
		{"git.fetch", "other.example/acme/widgets", "OTHER[.]example/Acme/.*"},
		{"gh.read", "acme/widgets", "Acme/.*"},
	} {
		for _, kind := range []string{"_", `"` + tc.op + `"`} {
			source := `allow(). deny() :- request(` + kind + `, R), matches(R, "` + tc.pattern + `").`
			if err := Check(source); err != nil {
				t.Fatal(err)
			}
			run := Evaluate(t.Context(), source, Facts{}, requestinfo.RequestInfo{Operation: tc.op, Target: tc.target})
			if run.Allow || !run.Deny || run.Error != "" {
				t.Errorf("%s: %+v", source, run)
			}
		}
	}
}

func TestAPIRequestsNeedAnExactCall(t *testing.T) {
	for _, req := range []requestinfo.RequestInfo{
		{Permission: "aws:api"},
		{Permission: "aws:api", AWSService: "dynamodb", Method: "POST", Path: "/"},
		{Permission: "aws:api", AWSService: "s3", AWSRegion: "us-east-1", Method: "GET", Path: "/bucket/key"},
	} {
		if _, err := callOf(req); err == nil {
			t.Errorf("accepted incomplete or misclassified call: %+v", req)
		}
	}
}
