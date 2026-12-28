package convscope

import (
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// An exception also stops a request that includes it.
func TestExceptions(t *testing.T) {
	role := func(resource string) requestinfo.RequestInfo {
		return requestinfo.RequestInfo{Permission: "aws:s3:GetObject", AWSRegion: "eu-west-1", AWSResource: resource}
	}
	perm := func(permission, target string) requestinfo.RequestInfo {
		return requestinfo.RequestInfo{Permission: permission, Target: target}
	}
	const secret = "arn:aws:s3:::secret-logs"
	for _, tc := range []struct {
		policy string
		req    requestinfo.RequestInfo
		want   bool
	}{
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"). deny() :- request("aws", "s3", "GetObject", "eu-west-1", R), matches(R, ".*secret.*").`, role(secret), false},
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"). deny() :- request("aws", "s3", "GetObject", "eu-west-1", R), matches(R, ".*secret.*").`, role(""), false},
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"). deny() :- request("aws", "s3", "GetObject", "eu-west-1", R), matches(R, ".*secret.*").`, role("arn:aws:s3:::app"), true},
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"), !secret(). secret() :- odd(R), matches(R, ".*secret.*"). odd(R) :- request("aws", _, _, _, R).`, role(""), false},
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"), !request("aws", "s3", "GetObject", "eu-west-1", "x").`, role(""), false},
		// It is about another role, operation or an allowed part.
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"). deny() :- request("aws", "iam", _).`, role(""), true},
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"). deny() :- request("git.push", _, "main").`, role(""), true},
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"). allow() :- request("aws", "s3", "GetObject", "eu-west-1", "x").`, role(""), true},
		{`allow() :- request("aws", "s3", "GetObject", "eu-west-1"). deny() :- request("aws", "s3", "GetObject", "eu-west-1").`, role(""), false},

		{`allow() :- request("cloudflare"). deny() :- request("cloudflare", "acme.dev").`, requestinfo.RequestInfo{Permission: "cloudflare:dns", Target: "account", Method: "GET", Path: "/client/v4/x"}, false},
		{`allow() :- request("cloudflare"). deny() :- request("cloudflare", "acme.dev").`, requestinfo.RequestInfo{Permission: "cloudflare:dns", Target: "example.com", Method: "GET", Path: "/client/v4/x"}, true},
		{`allow() :- request("cloudflare", "account").`, requestinfo.RequestInfo{Permission: "cloudflare:workers", Target: "account", Method: "GET", Path: "/client/v4/x"}, true},

		{`allow() :- request("hcloud", "prod"). deny() :- request("hcloud", "prod", "DELETE").`, perm("hcloud:write", "prod"), false},
		{`allow() :- request("hcloud", "prod"). deny() :- request("hcloud", "prod", "DELETE").`, requestinfo.RequestInfo{Permission: "hcloud:write", Target: "prod", Method: "POST", Path: "/v1/servers"}, true},
		{`allow() :- request("hcloud", "prod"). deny() :- request("hcloud", "prod", "DELETE").`, requestinfo.RequestInfo{Permission: "hcloud:write", Target: "prod", Method: "DELETE", Path: "/v1/servers/7"}, false},
		{`allow() :- request("ssh.exec", "staging", "deploy", "uptime").`, requestinfo.RequestInfo{Permission: "ssh:staging:deploy:exec", Command: "uptime; id"}, false},
		{`allow() :- request("ssh.exec", "staging", "deploy", C), !matches(C, "rm .*").`, requestinfo.RequestInfo{Permission: "ssh:staging:deploy:exec", Command: "rm a\nb"}, false},

		// A rule for modeled actions does not grant requests on the separate API role.
		{`allow() :- request("aws").`, requestinfo.RequestInfo{Permission: "aws:api", AWSService: "dynamodb", AWSRegion: "eu-west-1", Method: "POST", Path: "/", AWSAction: "GetItem"}, false},
		{`allow() :- request("aws.api", "dynamodb", _, "POST", "/", "GetItem").`, requestinfo.RequestInfo{Permission: "aws:api", AWSService: "dynamodb", AWSRegion: "eu-west-1", Method: "POST", Path: "/"}, false},
		// Denials propagate to broader requests. Allowances stay on the named operation.
		{`allow() :- request("ssh.exec", "staging", "deploy"). deny() :- request("ssh.sftp", "staging").`, perm("ssh:staging:deploy:exec", "staging"), false},
		{`allow() :- request("ssh.exec", "staging", "deploy").`, perm("ssh:staging:deploy:sftp", "staging"), false},
		{`allow() :- request("secret.raw","token").`, requestinfo.RequestInfo{Permission: "token:use", Target: "token@https://example.com", Method: "GET", Path: "/x"}, false},
		{`allow() :- request("secret.use","token").`, perm("token:raw", "token"), false},
		{`allow() :- request("gh.project.write","acme/1").`, perm("github:projects:read", "acme/1"), false},
		{`allow() :- request("gh.project.write","acme/1"). deny() :- request("gh.project.read","acme/1").`, perm("github:projects:write", "acme/1"), false},
		{`allow() :- request("ssh.exec", "staging", "deploy", "uptime").`, perm("ssh:staging:deploy:sftp", "staging"), false},
		{`allow() :- request("hcloud", "prod").`, perm("hcloud:read", "prod"), true},
		{`allow() :- request("hcloud", "prod", "POST").`, perm("hcloud:read", "prod"), false},
		{`allow() :- request("cloudflare", "account").`, requestinfo.RequestInfo{Permission: "cloudflare:dns", Target: "acme.dev", Method: "GET", Path: "/client/v4/x"}, false},

		// Baxter has these names in lower case.
		{`allow() :- request(_, "github.com/acme/widgets"). deny() :- request("git.push", "github.com/Acme/Widgets", "main").`, request("git.push", "github.com/acme/widgets", "main", ""), false},
		{`allow() :- request(_, "github.com/acme/widgets"). deny() :- request(_, "github.com/Acme/Widgets", "main").`, request("git.push", "github.com/acme/widgets", "main", ""), false},
		{`allow() :- request("git.push", "github.com/acme/widgets", "Main").`, request("git.push", "github.com/acme/widgets", "main", ""), false},
		// A host, a project and a secret can have the same name.
		{`allow() :- request(_, "staging").`, perm("ssh:staging:root:exec", "staging"), false},
		{`allow() :- request("ssh.exec", "staging").`, perm("ssh:staging:root:exec", "staging"), true},
	} {
		if run := Evaluate(t.Context(), tc.policy, testFacts, tc.req); run.Allow != tc.want {
			t.Errorf("%s\n%+v: allow %t, error %q", tc.policy, tc.req, run.Allow, run.Error)
		}
	}
}

// What GitHub answers can be from several repositories. Then one that is denied can be in it.
func TestReadsOfManyRepositories(t *testing.T) {
	const private = `deny() :- request("gh.read", "acme/private").`
	many := []string{"/users/x/events", "/search/code", "/notifications", "/orgs/x/repos", "/user/repos", "/repositories/7", "/repos/acme", "/events"}
	for _, tc := range []struct {
		deny   string
		routes []string
		want   bool
	}{
		{private, many, false},
		{`deny() :- request("gh.read", R), matches(R, "acme/p.*").`, many, false},
		{`deny() :- request(_, "Acme/private").`, many, false},
		{`deny() :- request("gh.read").`, many, false},
		{`deny() :- request("gh.project.read", "acme/7").`, []string{"/orgs/acme/projectsV2/7/items"}, false},
		{private, []string{"/user", "/rate_limit", "/meta", "/repos/acme/widgets", "/repos/acme/widgets/issues"}, true},
		{private, []string{"/repos/acme/private", "/repos/Acme/Private/issues"}, false},
		// It is not about reading.
		{`deny() :- request("git.push", "github.com/acme/private").`, many, true},
		{`deny() :- request(Op, "acme/private"), Op != "gh.read", Op != "gh.project.read".`, many, true},
		{`deny() :- request("ssh.exec", "prod").`, many, true},
	} {
		for _, route := range tc.routes {
			for _, method := range []string{"GET", "HEAD"} {
				req := requestinfo.RequestInfo{Permission: "github:api", Operation: method + " api.github.com" + route}
				got := Policies{Client: tc.deny + "\n" + `allow() :- request("gh.api").`}.Decide(t.Context(), Facts{}, req)
				if got.Allow != tc.want || got.Deny == tc.want || got.Error != "" {
					t.Errorf("%s\n%s %s: %+v", tc.deny, method, route, got)
				}
			}
		}
	}
}
