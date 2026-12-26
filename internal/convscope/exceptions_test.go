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

		{`allow() :- request("hcloud.write", "prod"). deny() :- request("hcloud.write", _, _, _, "env=db").`, perm("hcloud:write", "prod"), false},
		{`allow() :- request("hcloud.write", "prod"). deny() :- request("hcloud.write", _, _, _, "env=db").`, requestinfo.RequestInfo{Permission: "hcloud:write", Target: "prod[env=ci]", Method: "POST", Path: "/v1/x"}, true},
		{`allow() :- request("hcloud.dns", "prod", "acme.dev"). deny() :- request("hcloud.dns", "prod", "acme.dev", _, "www").`, perm("hcloud:dns", "prod/acme.dev"), false},
		{`allow() :- request("hcloud.dns", "prod", "acme.dev"). deny() :- request("hcloud.dns", "prod", "acme.dev", _, "www").`, requestinfo.RequestInfo{Permission: "hcloud:dns", Target: "prod/acme.dev/api", Method: "PUT"}, true},
		{`allow() :- request("cloudflare", "dns"). deny() :- request("cloudflare", "dns", "acme.dev").`, perm("cloudflare:dns", "account"), false},
		{`allow() :- request("cloudflare", "dns"). deny() :- request("cloudflare", "dns", "acme.dev").`, perm("cloudflare:dns", "example.com"), true},
		{`allow() :- request("cloudflare", "workers", "account").`, perm("cloudflare:workers", "account"), true},

		{`allow() :- request("hcloud.write", "prod"). deny() :- request("hcloud.write", "prod", "DELETE").`, perm("hcloud:write", "prod"), false},
		{`allow() :- request("hcloud.write", "prod"). deny() :- request("hcloud.write", "prod", "DELETE").`, requestinfo.RequestInfo{Permission: "hcloud:write", Target: "prod", Method: "POST", Path: "/v1/servers"}, true},
		{`allow() :- request("hcloud.write", "prod"). deny() :- request("hcloud.write", "prod", "DELETE").`, requestinfo.RequestInfo{Permission: "hcloud:write", Target: "prod", Method: "DELETE", Path: "/v1/servers/7"}, false},
		{`allow() :- request("ssh.exec", "staging", "deploy", "uptime").`, requestinfo.RequestInfo{Permission: "ssh:staging:deploy:exec", Command: "uptime; id"}, false},
		{`allow() :- request("ssh.exec", "staging", "deploy", C), !matches(C, "rm .*").`, requestinfo.RequestInfo{Permission: "ssh:staging:deploy:exec", Command: "rm a\nb"}, false},

		// An operation that can do what another one can.
		{`allow() :- request("ssh.exec", "staging", "deploy"). deny() :- request("ssh.sftp", "staging").`, perm("ssh:staging:deploy:exec", "staging"), false},
		{`allow() :- request("ssh.exec", "staging", "deploy").`, perm("ssh:staging:deploy:sftp", "staging"), true},
		{`allow() :- request("ssh.exec", "staging", "deploy", "uptime").`, perm("ssh:staging:deploy:sftp", "staging"), false},
		{`allow() :- request("hcloud.write", "prod").`, perm("hcloud:read", "prod"), true},
		{`allow() :- request("hcloud.write", "prod", "POST").`, perm("hcloud:read", "prod"), false},
		{`allow() :- request("cloudflare", "dns", "account").`, perm("cloudflare:dns", "acme.dev"), true},

		// Baxter has these names in lower case.
		{`allow() :- request(_, "acme/widgets"). deny() :- request("git.push", "Acme/Widgets", "main").`, request("git.push", "acme/widgets", "main", ""), false},
		{`allow() :- request(_, "acme/widgets"). deny() :- request(_, "Acme/Widgets", "main").`, request("git.push", "acme/widgets", "main", ""), false},
		{`allow() :- request("git.push", "acme/widgets", "Main").`, request("git.push", "acme/widgets", "main", ""), false},
		// A host, a project and a secret can have the same name.
		{`allow() :- request(_, "staging").`, perm("ssh:staging:root:exec", "staging"), false},
		{`allow() :- request("ssh.exec", "staging").`, perm("ssh:staging:root:exec", "staging"), true},
	} {
		if run := Evaluate(t.Context(), tc.policy, 1, testFacts, tc.req); run.Allow != tc.want {
			t.Errorf("%s\n%+v: allow %t, error %q", tc.policy, tc.req, run.Allow, run.Error)
		}
	}
}
