package convscope

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDescribe(t *testing.T) {
	const push = `allow() :- request("git.push", "acme/widgets", B)`
	for rule, want := range map[string]string{
		`allow() :- request("read", "acme/widgets").`:                        "acme/widgets|Read|",
		`allow() :- request("read", R).`:                                     "|Read|",
		`allow() :- request("git.push", "acme/widgets", "dev").`:             "acme/widgets|Push|dev!",
		`allow() :- request("git.push", "acme/widgets").`:                    "acme/widgets|Push|!",
		push + `, matches(B, "agent/ivy/.*").`:                               "acme/widgets|Push|agent/ivy/*",
		push + `, matches(B, "main|dev").`:                                   "acme/widgets|Push|dev or main!",
		push + `, matches(B, "(main|dev)").`:                                 "acme/widgets|Push|dev or main!",
		push + `, matches(B, "v1\\.[0-9]+").`:                                `acme/widgets|Push|v1.<number>!`,
		push + `, matches(B, "v1\\.x").`:                                     "acme/widgets|Push|v1.x!",
		push + `, matches(B, "v1.x").`:                                       "acme/widgets|Push|/v1.x/!",
		push + `, matches(B, "(?i)dev").`:                                    "acme/widgets|Push|/(?i)dev/!",
		push + `, B != "main", !matches(B, "release/.*").`:                   "acme/widgets|Push|All Except main and release/*!",
		push + `, B = "dev".`:                                                "acme/widgets|Push|dev!",
		push + `, "dev" = B.`:                                                "acme/widgets|Push|dev!",
		push + `, helper(B).`:                                                "?",
		`allow() :- request("pr.create", "acme/widgets", _, "dev").`:         "acme/widgets|Open PR|Any Head → dev",
		`allow() :- request("issue.comment", "acme/widgets", "41").`:         "acme/widgets|Comment on Issue|#41",
		`allow() :- request("pr.edit", R, N), created(R, N, "dev").`:         "|Edit PR|Its Own → dev",
		`allow() :- request("pr.edit", "a/b", N), created("a/b", N, _).`:     "a/b|Edit PR|Its Own",
		`allow() :- request("pr.edit", "a/b", N), created("a/b", N, "dev").`: "a/b|Edit PR|Its Own → dev",
		`allow() :- request("pr.edit", "a/b", N), created("a/c", N, _).`:     "?",
		`allow() :- request("pr.edit", "a/b", "7"), created("a/b", "7", _).`: "?",
		`allow() :- request("pr.edit", "a/b", N), N > 5.`:                    "?",
		`allow().`:                     "|Everything|!",
		`allow() :- workspace("a/b").`: "?",
		`allow() :- request("pr.create", "a/b", B, B).`:                                      "?", // equal branches
		`allow() :- request("pr.create", "a/b", "fix").`:                                     "a/b|Open PR|fix → Any Base",
		`allow() :- request("git.push", "a/b", "x", "y").`:                                   "?", // never true
		`allow() :- request("sign.commit").`:                                                 "|Sign Commits|",
		`allow() :- request("git.push").`:                                                    "|Push|!",
		`allow() :- request("ssh.exec", "staging", "deploy").`:                               "staging|Run|deploy!",
		`allow() :- request("hcloud", "prod", "DELETE", "/v1/servers/7").`:                   "prod|Delete Server|7!",
		`allow() :- request("hcloud", "prod", "DELETE", "/v1/new/7").`:                       "prod|API|DELETE / /v1/new/7!",
		`allow() :- request("hcloud", "prod", "GET", "/v1/servers").`:                        "prod|List Servers|",
		`allow() :- request("hcloud", "prod", "DELETE").`:                                    "prod|API|DELETE!",
		`allow() :- request("hcloud.server.delete", "prod", "7").`:                           "prod|Delete Server|7!",
		`allow() :- request("hcloud.server.delete", "prod").`:                                "prod|Delete Server|Any Server!",
		`allow() :- request("hcloud.server.create", "prod").`:                                "prod|Create Server|!",
		`allow() :- request("hcloud.zone_rrset.set_records", "prod", "acme.dev", "www", _).`: "prod|Zone Record: Set Records|acme.dev / www!",
		`allow() :- request("hcloud.server.reboot", "prod", S), matches(S, "7|8").`:          "prod|Reboot Server|7 or 8!",
		`allow() :- request("hcloud.server.delete", "prod", "7"), resource("web-1").`:        "?",
		`allow() :- request("run.rerun", "a/b", "7", "failed").`:                             "a/b|Rerun Workflow|#7 / failed",
		`allow() :- request("cloudflare", "acme.dev", "GET").`:                               "acme.dev|API|GET!",
		`allow() :- request(_, "a/b").`:                                                      "a/b|Everything|!",
		`allow() :- request(_, _).`:                                                          "|Everything|!",
		`allow() :- request(_, "a/b", _).`:                                                   "?",
		`deny() :- request(_, "a/b", "main").`:                                               "a/b|Everything|main!",
		`deny() :- request(_, "a/b", B), matches(B, "release/.*").`:                          "a/b|Everything|release/*!",
		`allow() :- request(Op, "a/b").`:                                                     "?",
		`allow() :- request("hcloud.delete", "a/b").`:                                        "?",
		`allow() :- request("read", "a/b"), !helper().`:                                      "?",
		`allow() :- request("read", "a/b"), matches(X, "dev").`:                              "?",
		`allow() :- request("read", "a/b"), request("read", "a/c").`:                         "?",
	} {
		lines, err := Describe(rule, "agent/ivy/")
		if err != nil || len(lines) != 1 {
			t.Errorf("%s: %v, %v", rule, lines, err)
			continue
		}
		l, got := lines[0], "?"
		if l.Known() {
			got = l.Target + "|" + l.Action + "|" + l.Object
			if l.Risky {
				got += "!"
			}
		}
		if got != want || l.Rule == "" {
			t.Errorf("%s:\n got %s\nwant %s", rule, got, want)
		}
	}
	lines, err := Describe(`x() :- request("read", "a/b"). deny() :- x(). allow().`, "")
	if err != nil || len(lines) != 2 || !lines[0].Deny || lines[0].Known() || lines[1].Deny {
		t.Errorf("%+v, %v", lines, err)
	}
}

// How many rules of real models have words.
func TestDescribeRecorded(t *testing.T) {
	files, _ := filepath.Glob("testdata/policies/*/*/*.dl")
	var known, all int
	for _, file := range files {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := Describe(string(source), "")
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			all++
			if l.Known() {
				known++
			} else {
				t.Logf("%s: %s", strings.TrimPrefix(file, "testdata/policies/"), l.Rule)
			}
		}
	}
	t.Logf("%d of %d rules in %d policies", known, all, len(files))
	if known*10 < all*9 {
		t.Error("too few rules have words")
	}
}

func TestGlob(t *testing.T) {
	for pattern, want := range map[string]string{
		`agent/ivy/.*`:           "agent/ivy/*",
		`v0\.8\.[0-9]+`:          "v0.8.<number>",
		`v0\.8\.\d+`:             "v0.8.<number>",
		`^dev$`:                  "dev",
		`main|may|dev`:           "dev or main or may",
		`(feat|fix)/.*`:          "feat/* or fix/*",
		`(?:a|b)`:                "a or b",
		`release/[^/]+`:          "release/<name>",
		`v1\.[0-9]+(-rc[0-9]+)?`: "v1.<number> or v1.<number>-rc<number>",
		`.*`:                     "*",
		// Not exactly one of these, so it stays as it is.
		`v1.0`:            "/v1.0/",
		`v.+`:             "/v.+/",
		`[a-z]+`:          "/[a-z]+/",
		`[0-9]*`:          "/[0-9]*/",
		`[0-9]{2}`:        "/[0-9]{2}/",
		`(?i)dev`:         "/(?i)dev/",
		`(?s).*`:          "/(?s).*/",
		`a$b`:             "/a$b/",
		`a\*`:             `/a\*/`,
		`<number>`:        "/<number>/",
		`(a|b)(c|d)(e|f)`: "/(a|b)(c|d)(e|f)/",
		``:                "//",
		`(`:               "/(/",
	} {
		if got := glob(pattern); got != want {
			t.Errorf("%s: got %s, want %s", pattern, got, want)
		}
	}
}
