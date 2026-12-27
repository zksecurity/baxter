package convscope

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// Asking for less is never less permitted: if a policy allows a request, it allows
// each part of it. This tries random policies on requests and their parts.
func TestAskingForLess(t *testing.T) {
	r := requestinfo.RequestInfo{}
	with := func(perm, target, resource, method, path, command string) requestinfo.RequestInfo {
		r.Permission, r.Target, r.AWSResource, r.Method, r.Path, r.Command = perm, target, resource, method, path, command
		if r.AWSRegion = ""; strings.HasPrefix(perm, "aws:s3:") {
			r.AWSRegion = "a"
		}
		return r
	}
	// Each request, and parts of it.
	parts := [][]requestinfo.RequestInfo{
		{with("aws:full", "", "", "", "", ""), with("aws:s3:GetObject", "", "", "", "", ""), with("aws:s3:GetObject", "", "b", "", "", ""), with("aws:s3:PutObject", "", "c", "", "", "")},
		{with("aws:s3:GetObject", "", "", "", "", ""), with("aws:s3:GetObject", "", "b", "", "", ""), with("aws:s3:GetObject", "", "c", "", "", "")},
		{with("cloudflare:a", "account", "", "", "", ""), with("cloudflare:a", "b", "", "", "", ""), with("cloudflare:a", "b", "", "GET", "/a", ""), with("cloudflare:a", "account", "", "GET", "/a", "")},
		{with("cloudflare:a", "account", "", "GET", "/a", ""), with("cloudflare:a", "b", "", "GET", "/a", "")},
		{with("cloudflare:a", "b", "", "", "", ""), with("cloudflare:a", "b", "", "GET", "/a", ""), with("cloudflare:a", "b", "", "POST", "/b", "")},
		{with("hcloud:write", "a", "", "", "", ""), with("hcloud:write", "a", "", "GET", "/a", ""), with("hcloud:write", "a[b=c]", "", "POST", "/b", ""),
			with("hcloud:read", "a", "", "", "", ""), with("hcloud:read", "a", "", "GET", "/a", "")},
		{with("hcloud:write", "a", "", "GET", "/a", ""), with("hcloud:write", "a[b=c]", "", "GET", "/a", ""), with("hcloud:read", "a", "", "GET", "/a", "")},
		{with("hcloud:dns", "a/b", "", "", "", ""), with("hcloud:dns", "a/b/c", "", "POST", "", ""), with("hcloud:dns", "a/b", "", "POST", "", "")},
		{with("ssh:a:b:exec", "a", "", "", "", ""), with("ssh:a:b:exec", "a", "", "", "", "c"), with("ssh:a:b:sftp", "a", "", "", "", "")},
		{with("token:raw", "a", "", "", "", ""), with("token:use", "a@https://b", "", "", "", ""), with("token:use", "a@https://b", "", "GET", "/a", "")},
	}
	pick := func(from []string) string { return from[rand.IntN(len(from))] }
	values := []string{`"a"`, `"b"`, `"c"`, `"b=c"`, `"GET"`, `"POST"`, `"/a"`, `"https://b"`, `"account"`, `"s3"`, `"GetObject"`, `""`}
	names := []string{"X", "Y", "Z", "W"}
	policy := func(ops []string) string {
		var out strings.Builder
		for range 2 + rand.IntN(4) {
			head := pick([]string{"allow()", "allow()", "allow()", "deny()", "p(1)", "q(1)"})
			op := `"` + pick(ops) + `"`
			args, vars := []string{op}, []string{}
			if rand.IntN(8) == 0 {
				args[0] = "_"
			}
			for i := range rand.IntN(5) {
				if rand.IntN(6) == 0 {
					args = append(args, "_")
				} else if rand.IntN(3) > 0 {
					args = append(args, names[i])
					vars = append(vars, names[i])
				} else {
					args = append(args, pick(values))
				}
			}
			body := []string{"request(" + strings.Join(args, ", ") + ")"}
			if len(vars) > 0 {
				v := pick(vars)
				body = append(body, pick([]string{v + " != " + pick(values), v + " = " + pick(values), "matches(" + v + `, "a|b|/a")`, "!matches(" + v + `, "b|GET|c")`, "!matches(" + v + `, "POST")`}))
			}
			if head != "p(1)" && head != "q(1)" {
				body = append(body, pick([]string{"!p(1)", "!q(1)", "p(1)", "q(1)", "n(1)", "n(2)", "1 = 1", "1 = 1"}))
			}
			fmt.Fprintf(&out, "%s :- %s.\n", head, strings.Join(body, ", "))
		}
		return out.String() + `p(1) :- request("none"). q(1) :- request("none").
			c(1). c(2) :- p(1). c(3) :- q(1). n(C) :- c(_) |> do fn:group_by(), let C = fn:count().`
	}
	allowed, tried := 0, 0
	for range 4000 {
		group := parts[rand.IntN(len(parts))]
		var ops []string
		for _, req := range group {
			c, err := callOf(req)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(ops, c.op) {
				ops = append(ops, c.op)
			}
		}
		source := policy(ops)
		whole := Evaluate(t.Context(), source, 1, Facts{}, group[0])
		if whole.Error == "" {
			tried++
		}
		if !whole.Allow {
			continue
		}
		allowed++
		for _, part := range group[1:] {
			if run := Evaluate(t.Context(), source, 1, Facts{}, part); !run.Allow {
				a, _ := callOf(group[0])
				b, _ := callOf(part)
				t.Fatalf("allows %s %q and not %s %q (%s)\n%s", a.op, a.args, b.op, b.args, run.Error, source)
			}
		}
	}
	t.Logf("%d policies, %d allowed the whole", tried, allowed)
	if tried < 2000 || allowed < 200 {
		t.Error("too few policies say something")
	}
}

// An exception only counts if it can be about the request.
func TestExceptionsThatApply(t *testing.T) {
	create := requestinfo.RequestInfo{Permission: "aws:s3:PutObject", AWSRegion: "eu-west-1", AWSResource: "arn:aws:s3:::app/x"} // without a function
	const allow = `allow() :- request("aws", "s3", "PutObject", "eu-west-1", "arn:aws:s3:::app/x"). `
	for rule, want := range map[string]bool{
		`deny() :- request("aws", "s3", M, _, _, _), M != "PutObject".`:                                         true,
		`deny() :- request("aws", "s3", M, _, P, L), M != "PutObject", L != "arn:f".`:                           true,
		`deny() :- request("aws", "s3", "PutObject", _, P, L), P != "arn:aws:s3:::app/x", matches(L, "arn.*").`: true,
		`deny() :- request("aws", "s3", M, _, P, L), M = "DeleteObject", L != "arn:f".`:                         true,
		`deny() :- request("aws", "s3", M, _, P, L), matches(P, "arn:aws:s3:::other/.*"), L != "arn:f".`:        true,
		`deny() :- request("aws", "s3", M, _, P, L), !matches(P, "arn:aws:s3:::app/.*"), L != "arn:f".`:         true,
		`deny() :- request("aws", "s3", M, _, P, L), M = "PutObject", L = "arn:f".`:                             false,
		`deny() :- request("aws", "s3", M, _, P, L), M != "GetObject", matches(L, "arn.*").`:                    false,
		`deny() :- request("aws", "s3", M, _, P, L), matches(P, "arn:aws:s3:::app/.*"), L != "arn:f".`:          false,
		`deny() :- secret(L), request("aws", "s3", _, _, _, L). secret("arn:f").`:                               false,
		`deny() :- request("aws", "s3", "PutObject", _, _, _).`:                                                 false,
	} {
		run := Evaluate(t.Context(), allow+rule, 1, Facts{}, create)
		if run.Error != "" || run.Allow != want {
			t.Errorf("%s: %v %s", rule, run.Allow, run.Error)
		}
	}
	// Any function at the end is no limit.
	for rule, want := range map[string]bool{
		`allow() :- request("aws", "s3", "PutObject", _, P, _), matches(P, "arn:aws:s3:::.*").`: true,
		`allow() :- request("aws", "s3", _, _, _, _).`:                                          true,
		`allow() :- request("aws", "s3", "DeleteObject", _, _, _).`:                             false,
		`allow() :- request("aws", "s3", "PutObject", _, P, L), L != "arn:f".`:                  false,
	} {
		run := Evaluate(t.Context(), rule, 1, Facts{}, create)
		if run.Error != "" || run.Allow != want {
			t.Errorf("%s: %v %s", rule, run.Allow, run.Error)
		}
	}
}
