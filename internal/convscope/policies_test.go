package convscope

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

func TestPolicies(t *testing.T) {
	push := func(branch string) requestinfo.RequestInfo {
		return requestinfo.RequestInfo{Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Branch: branch}
	}
	dns := requestinfo.RequestInfo{Permission: "cloudflare:dns-read", Target: "acme.dev", Method: "GET", Path: "/zones/z/dns_records"}
	server := func(method string) requestinfo.RequestInfo {
		req := requestinfo.RequestInfo{Permission: "hcloud:write", Target: "ci"}
		if method != "" {
			req.Method, req.Path = method, "/v1/servers"
		}
		return req
	}
	read := func(permission, path string) requestinfo.RequestInfo {
		return requestinfo.RequestInfo{Permission: permission, Target: "ci", Method: "GET", Path: path}
	}
	const (
		readCI     = `allow() :- request("hcloud", "ci", "GET").`
		noMain     = `deny() :- request("git.push", "acme/widgets", "main").`
		readDNS    = `allow() :- request("cloudflare", _, "GET").`
		intentAcme = `intent("user:alice") :- request(_, Repo), matches(Repo, "acme/.*").`
		askAlice   = ` approval("user:alice") :- request("git.push").`
		pushAll    = `allow() :- request("git.push", "acme/widgets").`
	)
	for _, test := range []struct {
		name     string
		policies Policies
		req      requestinfo.RequestInfo
		want     Decision
	}{
		{"nothing", Policies{}, dns, Decision{}},
		{"client", Policies{Client: noMain + "\n" + readDNS}, dns, Decision{Allow: true, By: "client"}},
		{"intent", Policies{Client: intentAcme}, push("dev"), Decision{Intent: []string{"user:alice"}, By: "client"}},
		{"nothing is given by default", Policies{Client: intentAcme}, dns, Decision{}},
		{"approval", Policies{Client: askAlice}, push("dev"), Decision{Approval: []string{"user:alice"}, By: "client"}},
		{"approval of something else", Policies{Client: `approval("user:alice") :- request("issue.comment").`}, push("dev"), Decision{}},
		{"approval of one of two", Policies{Client: askAlice + ` approval("idp:ops") :- request("git.push", _, B), matches(B, "d.*").`}, push("dev"), Decision{Approval: []string{"user:alice", "idp:ops"}, By: "client"}},
		{"approval by the other one only", Policies{Client: `approval("user:bob") :- request("hcloud"). ` + askAlice}, push("dev"), Decision{Approval: []string{"user:alice"}, By: "client"}},
		{"intent and approval", Policies{Client: intentAcme + askAlice}, push("dev"), Decision{Intent: []string{"user:alice"}, Approval: []string{"user:alice"}, By: "client"}},
		{"allow over approval", Policies{Client: askAlice, Manual: pushAll}, push("dev"), Decision{Allow: true, By: "manual"}},
		{"deny over approval", Policies{Client: noMain + askAlice}, push("main"), Decision{Deny: true, By: "client"}},
		{"approval of a manual policy", Policies{Manual: askAlice}, push("dev"), Decision{}},
		{"approval of all with an exception", Policies{Client: `approval("user:alice") :- request("hcloud", "ci"), !gone(). gone() :- request("hcloud", "ci", "DELETE").`}, server(""), Decision{}},
		{"allow over intent", Policies{Client: intentAcme + "\n" + pushAll}, push("dev"), Decision{Allow: true, By: "client"}},
		{"manual over intent", Policies{Client: intentAcme, Manual: pushAll}, push("dev"), Decision{Allow: true, By: "manual"}},
		{"deny over intent", Policies{Client: noMain + "\n" + intentAcme}, push("main"), Decision{Deny: true, By: "client"}},
		{"intent of a manual policy", Policies{Manual: intentAcme}, push("dev"), Decision{}},
		{"an exception of intent", Policies{Client: `intent("user:alice") :- request("hcloud", "ci"), !gone(). gone() :- request("hcloud", "ci", "DELETE").`}, server(""), Decision{}},
		{"an exception of intent that does not apply", Policies{Client: `intent("user:alice") :- request("hcloud", "ci"), !gone(). gone() :- request("hcloud", "ci", "DELETE").`}, server("POST"), Decision{Intent: []string{"user:alice"}, By: "client"}},
		{"no rule for it", Policies{Client: noMain}, dns, Decision{}},
		{"everything", Policies{Client: "allow(). " + noMain}, push("dev"), Decision{Allow: true, By: "client"}},
		{"all but main", Policies{Client: "allow(). " + noMain}, push("main"), Decision{Deny: true, By: "client"}},
		{"manual", Policies{Client: noMain + "\n" + readDNS, Manual: pushAll}, push("dev"), Decision{Allow: true, By: "manual"}},
		{"a deny next to an allow", Policies{Client: noMain + "\n" + pushAll, Manual: pushAll}, push("main"), Decision{Deny: true, By: "client"}},
		{"client deny", Policies{Client: noMain, Manual: pushAll}, push("main"), Decision{Deny: true, By: "client"}},
		{"manual deny", Policies{Client: pushAll, Manual: noMain}, push("main"), Decision{Deny: true, By: "manual"}},
		{"a deny of a part", Policies{Client: `deny() :- request("hcloud", "ci", "DELETE").`, Manual: `allow() :- request("hcloud", "ci").`}, server(""), Decision{Deny: true, By: "client"}},
		{"a deny of another part", Policies{Client: `deny() :- request("hcloud", "ci", "DELETE").`, Manual: `allow() :- request("hcloud", "ci").`}, server("POST"), Decision{Allow: true, By: "manual"}},
		{"a deny of all but reading", Policies{Client: `deny() :- request("hcloud", "ci", M), M != "GET".`, Manual: readCI}, read("hcloud:read", "/v1/servers"), Decision{Allow: true, By: "manual"}},
		{"a deny of a path", Policies{Client: `deny() :- request("hcloud", "ci", "GET", "/v1/servers").`, Manual: readCI}, read("hcloud:read", "/v1/servers"), Decision{Deny: true, By: "client"}},
		{"a deny of a part of reading", Policies{Client: `deny() :- request("hcloud", "ci", "GET", "/v1/servers").`, Manual: readCI}, read("hcloud:read", ""), Decision{Deny: true, By: "client"}},
		{"a deny of another path", Policies{Client: `deny() :- request("hcloud", "ci", "GET", "/v1/servers").`, Manual: readCI}, read("hcloud:read", "/v1/volumes"), Decision{Allow: true, By: "manual"}},
		{"a deny of a secret itself", Policies{Client: `deny() :- request("secret.raw", "x").`, Manual: `allow() :- request("secret.use", "x").`}, requestinfo.RequestInfo{Permission: "token:use", Target: "x@https://a.b"}, Decision{Allow: true, By: "manual"}},
		// What one policy does not allow is no deny for another.
		{"an exception of allow", Policies{Client: `allow() :- request("hcloud", "ci", M, P), !volumes(). volumes() :- request("hcloud", "ci", _, "/v1/volumes").`, Manual: `allow() :- request("hcloud", "ci").`}, server(""), Decision{Allow: true, By: "manual"}},
	} {
		if got := test.policies.Decide(t.Context(), Facts{}, test.req); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: %+v, want %+v", test.name, got, test.want)
		}
	}
	got := Policies{Client: "deny( :-\n" + readDNS}.Decide(t.Context(), Facts{}, dns)
	if got.Allow || !got.Deny || got.Error == "" {
		t.Errorf("a broken policy: %+v", got)
	}
}

func TestCheck(t *testing.T) {
	if err := (Policies{Client: `intent("user:alice") :- request("read").`}).Check(); err != nil {
		t.Error(err)
	}
	if err := (Policies{Manual: `intent("user:alice") :- request("read").`}).Check(); err == nil {
		t.Error("a manual policy can have intent(...)")
	}
	if err := (Policies{Manual: `approval("user:alice") :- request("read").`}).Check(); err == nil {
		t.Error("a manual policy can say who approves")
	}
	const noPushes = `deny() :- request("git.push").`
	for _, good := range []string{
		`allow() :- request("cloudflare", _, "GET").`,
		`# A comment with deny( in it.
deny() :- request("git.push", "Acme/Widgets", "main").`,
		`allow() :- request(Op, "acme/widgets"), Op != "git.push".`,
		`allow() :- request("git.push", R, B), mine(B), matches(R, "acme/[^/]+\\D*"). mine(B) :- request("git.push", _, B), matches(B, "Release/.*").`,
		`deny() :- request("cloudflare", _, M), M != "GET".`,
		`allow().`,
		`allow() :- request("read", R), matches(R, "acme/[^A-Z]+").`,
		`deny() :- request("git.push", R), R = "Acme/widgets".`, // Baxter writes it in lower case
		`deny() :- request("ssh.exec", "Staging").`,
		`deny() :- request("git.push", R), matches(R, "Acme/.*").`,
		`deny() :- request("git.push", R), matches(R, "(Acme|other)/.*").`,
		`deny() :- request("git.push", R), matches(R, "[A-Z]+/x").`,
		`deny() :- request(_, R), matches(R, "Acme/.*").`,
		`deny() :- request(Op, R), Op = "git.push", matches(R, "Acme.*").`,
		`repo(R) :- request("git.push", R). deny() :- repo(R), matches(R, "Acme/.*").`,
		`deny() :- request("git.push", R), workspace(R), matches(R, "Acme/.*").`,
		`deny() :- request("git.push", R), matches(R, "\\p{Lu}cme/.*").`,
		`deny() :- request("aws", "S3").`,
		`risky("git.push"). risky("git.create_tag"). deny() :- request(Op), risky(Op).`,
		`deny() :- request(_, S), matches(S, "Prod.*").`,
		`deny() :- request("read"), operation("issue.view").`,
		`deny() :- request("git.push"), operation("git.push").`,
		`deny() :- request("hcloud", "prod", M), matches(M, "[A-Z]+").`,
		`allow() :- request("read", R), matches(R, "(?i)Acme/[A-Za-z]+").`,
		`allow() :- request("git.push", R), request(_, "Acme/Widgets", "dev"), request(_, "acme/widgets").`,
		`allow() :- request("aws", "s3", "GetObject", "eu-west-1").`,
		`deny() :- request("aws", S, A), S = "S3", A = "DeleteObject".`,
		`deny() :- request("aws", "lambda", A), matches(A, "DeleteFunction").`,
		`deny() :- request("aws", S, A), S != "s3", matches(A, "DeleteFunction").`,
		`risky("DeleteFunction"). deny() :- request("aws", "s3"), risky(A), matches(A, "Delete.*"), other(A). other(A) :- request("aws", _, A).`,
		`deny() :- request("git.push", R, B), B = "Main", R = "Acme/Widgets", R = "acme/widgets", matches(R, "Acme/.*"), matches(B, "M.*").`,
		`deny() :- request("git.push", X, X).`,
		`allow() :- request("aws", "s3", A), !matches(A, "DeleteFunction").`,
		`deny() :- 1 = 1, 1 < 2, "a" != "b", matches("main", "ma.*"), !matches("main", "prod").`,
		`allow() :- request("git.push", _, B), B = "agent/ivy/fix", matches(B, "agent/{agent}/.*").`,
		`deny() :- request("git.push", _, B), B = "agent/ivy/fix", !matches(B, "agent/{agent}/.*").`,
		`allow() :- request(_, Name), Name = "acme/widgets".`,
		`allow() :- request(Op, Name), Name = "prod", Op = "ssh.exec".`,
		`allow() :- request(Op, Name), Name = "prod", request("ssh.exec").`,
		`allow() :- request("ssh.exec", H), Op = "ssh.sftp", N = "prod", !request(Op, N), H != N.`,
		`deny() :- request(_, Name), Name = "prod".`,
	} {
		if err := Check(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for bad, want := range map[string]string{
		`allow( :- request("read").`:                                                                 "",
		"allow().\n\ndeny() :- request(\"git.pusj\", \"acme/widgets\").":                             `line 3: there is no operation "git.pusj"`,
		`deny() :- request(Op, "acme/widgets"), Op = "git.pusj".`:                                    `there is no operation "git.pusj"`,
		`deny() :- request("read", "acme/widgets", "main").`:                                         "takes 1 argument",
		`deny() :- request("sign.commit", "acme/widgets").`:                                          "takes 0 arguments",
		`blok() :- request("git.push", "acme/widgets", "main"). allow().`:                            "blok is never used",
		`helper() :- request("read").`:                                                               "no allow(), intent(...), approval(...) or deny()",
		`deny() :- request("cloudflare", _, "delete").`:                                              `no method "delete"`,
		`deny() :- request("cloudflare", _, M), M = "delete".`:                                       `no method "delete"`,
		`allow() :- requst("read", "acme/widgets").`:                                                 "requst",
		`allow() :- request("read", R), matches(R, "(").`:                                            "",
		`n(X) :- request("read", X). n(Y) :- n(X), Y = fn:string:concat(X, "a"). allow() :- n("b").`: "",
		"": "empty",
		`allow(). block() :- request("git.push").`:              "deny() instead of block()",
		`allow() :- request("read"), request("git.push").`:      `both "read" and "git.push"`,
		`allow() :- request("read", "a/b"), request(_, "a/c").`: `both "a/b" and "a/c"`,
		`allow() :- request("aws", "s3", "GetObejct").`:         "no AWS action s3:GetObejct",
		`Package foo! deny() :- request("git.push").`:           "cannot use Package",
		`Use foo! allow().`:                                                       "cannot use Package",
		`Decl deny() descr [private()]. deny().`:                                  "cannot use Package",
		`deny() :- request("cloudflare", _, M), matches(M, "delete").`:            "upper case",
		`deny() :- request("hcloud", "prod", M), matches(M, "post|DELETE").`:      "upper case",
		`deny() :- request("read", "acme/widgets"), operation("issue.veiw").`:     `no operation "issue.veiw"`,
		`deny() :- request(Op, "acme/widgets", "main"), Op = "read".`:             "takes 1 argument",
		`allow() :- request("git.push", _, B), B = "agent/{agent}/fix".`:          "only for matches",
		`own("agent/{agent}/fix"). allow() :- request("git.push", _, B), own(B).`: "only for matches",
		// Through predicates and variables of the policy.
		`risky("git.psh"). deny() :- request(Op, _), risky(Op).`:            `no operation "git.psh"`,
		`op(O) :- request(O, _). deny() :- op("git.psh").`:                  `no operation "git.psh"`,
		`bad("delete"). deny() :- request("hcloud", _, M), bad(M).`:         `no method "delete"`,
		`deny() :- request("git.push", R), X = R, matches(X, "Acme/.*").`:   "bound variable",
		`deny() :- request(Op), Op = "git.push", Op = "git.delete_branch".`: "cannot be both",
		// Names of AWS.
		`deny() :- request("aws", S, "DeleteObjct").`:                `no AWS action "DeleteObjct"`,
		`deny() :- request("aws", "s3", A), A = "deleteObject".`:     "no AWS action s3:deleteObject",
		`deny() :- request("aws", "s3", A), matches(A, "delete.*").`: "no action matches",
		`deny() :- request("aws", "s4").`:                            `no AWS service "s4"`,
		// Others that are never written that way.
		`deny() :- request("git.push", _, "refs/heads/main").`: "without refs/",
		`deny() :- request("hcloud", _, _, "v1/servers").`:     "starts with a slash",
		`allow() :- request("aws.api", "dynamo").`:             `no AWS service "dynamo"`,
		`allow() :- request("aws.api", "s3").`:                 "has actions of its own",
		`deny() :- request("pr.comment", _, N), N = 12.`:       `write "12"`,
		// What an "=" says counts as if it stood in the place of the variable.
		`deny() :- 1 = 2.`: "never true",
		`deny() :- request("aws", S, A), S = "s3", A = "DeleteFunction".`:                  "no AWS action s3:DeleteFunction",
		`deny() :- request("aws", S, A), T = S, "S3" = T, A = "DeleteFunction".`:           "no AWS action s3:DeleteFunction",
		`deny() :- request("aws", "s3"), request("aws", _, "DeleteFunction").`:             "no AWS action s3:DeleteFunction",
		`deny() :- request("aws", "s3", A), matches(A, "DeleteFunction").`:                 "no action matches",
		`deny() :- request("aws", S, A), S = "s3", matches(A, "DeleteFunction").`:          "no action matches",
		`deny() :- matches("main", "prod").`:                                               "never true",
		`deny() :- request("git.push", _, B), B = "main", matches(B, "prod").`:             "never true",
		`deny() :- request("git.push", _, B), B = "main", !matches(B, "ma.*").`:            "never true",
		`deny() :- request("git.push", _, B), B = "main", matches(B, "agent/{agent}/.*").`: "never true",
		`deny() :- request("git.push", _, B), B = "main", B != "main".`:                    "never true",
		`deny() :- request("git.push", _, B), B = C, B != C.`:                              "never true",
		`deny() :- request("git.push", _, B), B = "Main", B = "main".`:                     `B cannot be both "Main" and "main"`,
		`deny() :- request("git.push", _, B), C = B, B = "Main", C = "main".`:              "cannot be both",
		`deny() :- request("git.push", R, "Main"), request("git.push", R, "main").`:        `both "Main" and "main"`,
		`deny() :- request("git.push", _, B), request("git.push", _, "main"), B = "dev".`:  "cannot be",
		`deny() :- request("read"), N = 3, N < 2.`:                                         "never true",
		`risky(A) :- A = "git.psh". deny() :- request(Op), risky(Op).`:                     `no operation "git.psh"`,
		`allow() :- request(_, Name), Name = "prod".`:                                      "name the operation",
		`allow() :- request(_, Name), X = "prod", Name = X.`:                               "name the operation",
		`intent("user:alice") :- request(Op, Name), Name = "prod", Op != "ssh.exec".`:      "name the operation",
		`intent() :- request("read").`:                                                     `such as intent("user:alice")`,
		`auto("user:alice") :- request("read").`:                                           "does not read yet",
		`approval("alice") :- request("read").`:                                            `such as approval("user:alice")`,
		`approval("user:") :- request("read").`:                                            "names one person",
		`approval(X) :- request("read", X).`:                                               "names one person",
		`approval("user:a", "user:b") :- request("read").`:                                 "names one person",
		`allow("user:alice") :- request("read").`:                                          "takes no arguments",
		`decide() :- request("read").`:                                                     "no allow()",
		`approval("user:alice") :- request("git.pusj").`:                                   `no operation "git.pusj"`,
		`approval("user:alice") :- request(_, Name), Name = "prod".`:                       "name the operation",
		"# only comments": "no allow(), intent(...), approval(...) or deny()",
	} {
		if err := Check(bad); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", bad, err, want)
		}
	}
	if err := (Policies{Client: `alow().`, Manual: noPushes}).Check(); err == nil || !strings.HasPrefix(err.Error(), "client policy: ") {
		t.Errorf("policies: %v", err)
	}
}

// The rules that people copy.
func TestCheckDocumentedRules(t *testing.T) {
	rule := regexp.MustCompile(`(?m)^[# ]*((?:allow\(\)|intent\(".*"\)|approval\(".*"\)|deny\(\)) :- .*\.)$`)
	for file, least := range map[string]int{"README.md": 10, "../../examples/baxter.yaml": 6} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		rules := rule.FindAllStringSubmatch(string(text), -1)
		if len(rules) < least {
			t.Errorf("%s: found only %d rules", file, len(rules))
		}
		for _, r := range rules {
			if err := Check(r[1]); err != nil {
				t.Errorf("%s: %s: %v", file, r[1], err)
			}
		}
	}
}

// The rules in examples/baxter.yaml for the secrets that an agent stored itself.
func TestOwnStoredSecrets(t *testing.T) {
	const own = `
		allow() :- request("secret.redeem", Ref), matches(Ref, "bxref:stored/{agent}/.*").
		allow() :- request("secret.delete", Ref), matches(Ref, "bxref:stored/{agent}/.*").`
	if err := Check(own); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		agent, ref string
		want       bool
	}{
		{"brisk-otter", "bxref:stored/brisk-otter/1", true},
		{"brisk-otter", "bxref:stored/brisk-otter/12", true},
		{"brisk-otter", "bxref:stored/brisk-otter-2/1", false},
		{"brisk-otter-2", "bxref:stored/brisk-otter-2/1", true},
		{"brisk-otter-2", "bxref:stored/brisk-otter/1", false},
		{"brisk-otter-2", "bxref:stored/brisk-otter/2", false},
		{"brisk-otter", "bxref:stored/0123456789abcdef0123456789abcdef", false},
	} {
		for _, permission := range []string{"token:redeem", "token:delete"} {
			req := requestinfo.RequestInfo{Permission: permission, Target: tc.ref}
			if run := Evaluate(t.Context(), own, Facts{Agent: tc.agent}, req); run.Allow != tc.want || run.Error != "" {
				t.Errorf("%s, %s %s: %+v", tc.agent, permission, tc.ref, run)
			}
			// Without the rules, storing a secret gives no access to it.
			if run := Evaluate(t.Context(), `allow() :- request("read").`, Facts{Agent: tc.agent}, req); run.Allow {
				t.Errorf("%s %s without a rule", permission, tc.ref)
			}
		}
	}
	// It is no access to other kinds of secrets.
	if run := Evaluate(t.Context(), own, Facts{Agent: "brisk-otter"}, requestinfo.RequestInfo{Permission: "token:raw", Target: "brisk-otter"}); run.Allow {
		t.Error("token:raw")
	}
}

func TestNameOfTheAgent(t *testing.T) {
	const own = `allow() :- request("git.push", _, B), matches(B, "agent/{agent}/.*").`
	if err := Check(own); err != nil {
		t.Error(err)
	}
	push := func(agent, branch string) Run {
		return Evaluate(t.Context(), own, Facts{Agent: agent}, request("git.push", "acme/widgets", branch, ""))
	}
	for branch, want := range map[string]bool{"agent/ivy/fix": true, "agent/fern/fix": false, "agent/ivyx/fix": false, "agent/{agent}/fix": false, "main": false} {
		if run := push("ivy", branch); run.Allow != want || run.Error != "" {
			t.Errorf("%s: %+v", branch, run)
		}
	}
	// A name is no pattern.
	if run := push(".*", "agent/fern/fix"); run.Allow {
		t.Error("a name was used as a pattern")
	}
	if run := push("", "agent//fix"); run.Allow || run.Error == "" {
		t.Errorf("without a name: %+v", run)
	}
	if err := Check(`allow() :- request("git.push", _, "agent/{agent}/fix").`); err == nil {
		t.Error("{agent} outside matches")
	}
}

func TestContradiction(t *testing.T) {
	const uptime = `allow() :- request("ssh.exec", "staging", "readonly", "uptime").` + "\n"
	for deny, bad := range map[string]bool{
		``: false,
		`deny() :- request("ssh.exec", "staging", "readonly", "reboot").`:                        false,
		`deny() :- request("ssh.exec", "staging", "root").`:                                      false,
		`deny() :- request("ssh.exec", "staging", "readonly", C), C != "uptime".`:                false,
		`deny() :- request("ssh.exec", "staging", "readonly").`:                                  true,
		`deny() :- request("ssh.exec").`:                                                         true,
		`ok("w"). deny() :- request("ssh.exec", "staging", "readonly", C), !ok(C).`:              true,
		`allow() :- request("git.push", "a/b", "dev"). deny() :- request("git.push", "a/b", _).`: true,

		// A deny() for a part.
		`allow() :- request("git.push", "a/b"). deny() :- request("git.push", "a/b", "main").`:                                        false,
		`allow() :- request("git.push", "a/b", B), matches(B, "x/.*"). deny() :- request("git.push", "a/b", "x/main").`:               false,
		`allow() :- request("git.push", "a/b", B), matches(B, "x/.*"). deny() :- request("git.push", "a/b", B), !matches(B, "x/.*").`: false,
		`allow() :- request("hcloud", "p"). deny() :- request("hcloud", "p", M), M != "GET".`:                                         false,
		// Another condition of the rule.
		`allow() :- request("pr.comment", "a/b", N), created("a/b", N, _). deny() :- request("pr.comment", "a/b", N), !created("a/b", N, _).`: false,
		// All of it, for texts that a pattern matches.
		`allow() :- request("git.push", "a/b", B), matches(B, "x/.*"). deny() :- request("git.push", "a/b").`:                                                          true,
		`allow() :- request("hcloud", "p", M, _), M = "GET". deny() :- request("hcloud", "p").`:                                                                        true,
		`allow() :- request("hcloud", "p", "GET", P), matches(P, "/v1/servers/[0-9]+(/actions)?"). deny() :- request("hcloud", "p", _, P), P != "/v1/servers/[0-9]+".`: true,
	} {
		if err := contradiction(t.Context(), uptime+deny, Facts{}); (err != nil) != bad {
			t.Errorf("%s\n%v", deny, err)
		}
	}
}
