package convscope

import (
	"testing"

	"github.com/zksecurity/baxter/internal/decider"
)

// An exception also stops a request that includes it.
func TestExceptions(t *testing.T) {
	role := func(resource string) decider.RequestInfo {
		return decider.RequestInfo{Permission: "aws:assume", Target: "logs-read", AWSResource: resource}
	}
	perm := func(permission, target string) decider.RequestInfo {
		return decider.RequestInfo{Permission: permission, Target: target}
	}
	const secret = "arn:aws:s3:::secret-logs"
	for _, tc := range []struct {
		policy string
		req    decider.RequestInfo
		want   bool
	}{
		{`allow() :- request("aws.assume", "logs-read"). block() :- request("aws.assume", "logs-read", R), matches(R, ".*secret.*").`, role(secret), false},
		{`allow() :- request("aws.assume", "logs-read"). block() :- request("aws.assume", "logs-read", R), matches(R, ".*secret.*").`, role(""), false},
		{`allow() :- request("aws.assume", "logs-read"). block() :- request("aws.assume", "logs-read", R), matches(R, ".*secret.*").`, role("arn:aws:s3:::app"), true},
		{`allow() :- request("aws.assume", "logs-read"), !secret(). secret() :- odd(R), matches(R, ".*secret.*"). odd(R) :- request("aws.assume", _, R).`, role(""), false},
		{`allow() :- request("aws.assume", "logs-read"), !request("aws.assume", "logs-read", "x").`, role(""), false},
		// It is about another role, operation or an allowed part.
		{`allow() :- request("aws.assume", "logs-read"). block() :- request("aws.assume", "tf-apply", _).`, role(""), true},
		{`allow() :- request("aws.assume", "logs-read"). block() :- request("git.push", _, "main").`, role(""), true},
		{`allow() :- request("aws.assume", "logs-read"). allow() :- request("aws.assume", "logs-read", "x").`, role(""), true},
		{`allow() :- request("aws.assume", "logs-read"). block() :- request("aws.assume", "logs-read").`, role(""), false},

		{`allow() :- request("hcloud.write", "prod"). block() :- request("hcloud.write", _, _, _, "env=db").`, perm("hcloud:write", "prod"), false},
		{`allow() :- request("hcloud.write", "prod"). block() :- request("hcloud.write", _, _, _, "env=db").`, decider.RequestInfo{Permission: "hcloud:write", Target: "prod[env=ci]", Method: "POST", Path: "/v1/x"}, true},
		{`allow() :- request("hcloud.dns", "prod", "acme.dev"). block() :- request("hcloud.dns", "prod", "acme.dev", _, "www").`, perm("hcloud:dns", "prod/acme.dev"), false},
		{`allow() :- request("hcloud.dns", "prod", "acme.dev"). block() :- request("hcloud.dns", "prod", "acme.dev", _, "www").`, decider.RequestInfo{Permission: "hcloud:dns", Target: "prod/acme.dev/api", Method: "PUT"}, true},
		{`allow() :- request("cloudflare", "dns"). block() :- request("cloudflare", "dns", "acme.dev").`, perm("cloudflare:dns", "account"), false},
		{`allow() :- request("cloudflare", "dns"). block() :- request("cloudflare", "dns", "acme.dev").`, perm("cloudflare:dns", "example.com"), true},
		{`allow() :- request("cloudflare", "workers", "account").`, perm("cloudflare:workers", "account"), true},

		{`allow() :- request("hcloud.write", "prod"). block() :- request("hcloud.write", "prod", "DELETE").`, perm("hcloud:write", "prod"), false},
		{`allow() :- request("hcloud.write", "prod"). block() :- request("hcloud.write", "prod", "DELETE").`, decider.RequestInfo{Permission: "hcloud:write", Target: "prod", Method: "POST", Path: "/v1/servers"}, true},
		{`allow() :- request("hcloud.write", "prod"). block() :- request("hcloud.write", "prod", "DELETE").`, decider.RequestInfo{Permission: "hcloud:write", Target: "prod", Method: "DELETE", Path: "/v1/servers/7"}, false},
		{`allow() :- request("ssh.exec", "staging", "deploy", "uptime").`, decider.RequestInfo{Permission: "ssh:staging:deploy:exec", Command: "uptime; id"}, false},
		{`allow() :- request("ssh.exec", "staging", "deploy", C), !matches(C, "rm .*").`, decider.RequestInfo{Permission: "ssh:staging:deploy:exec", Command: "rm a\nb"}, false},

		// An operation that can do what another one can.
		{`allow() :- request("ssh.exec", "staging", "deploy"). block() :- request("ssh.sftp", "staging").`, perm("ssh:staging:deploy:exec", "staging"), false},
		{`allow() :- request("ssh.exec", "staging", "deploy").`, perm("ssh:staging:deploy:sftp", "staging"), true},
		{`allow() :- request("ssh.exec", "staging", "deploy", "uptime").`, perm("ssh:staging:deploy:sftp", "staging"), false},
		{`allow() :- request("hcloud.write", "prod").`, perm("hcloud:read", "prod"), true},
		{`allow() :- request("hcloud.write", "prod", "POST").`, perm("hcloud:read", "prod"), false},
		{`allow() :- request("cloudflare", "dns", "account").`, perm("cloudflare:dns", "acme.dev"), true},

		// Baxter has these names in lower case.
		{`allow() :- request(_, "acme/widgets"). block() :- request("git.push", "Acme/Widgets", "main").`, request("git.push", "acme/widgets", "main", ""), false},
		{`allow() :- request(_, "acme/widgets"). block() :- request(_, "Acme/Widgets", "main").`, request("git.push", "acme/widgets", "main", ""), false},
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
