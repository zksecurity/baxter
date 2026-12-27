package config

import (
	"strings"
	"testing"
)

func TestPolicies(t *testing.T) {
	example := string(loadFilledExampleGatewayYAML(t))
	add := func(top, client string) error {
		text := strings.Replace(example, "\nclients:\n  claude:\n", "\n"+top+"clients:\n  claude:\n"+client, 1)
		_, err := ParseStrict([]byte(text))
		return err
	}
	const good = "    policy: |\n      # Never\n      deny() :- request(\"git.push\", \"acme/widgets\", \"main\").\n      allow() :- request(\"git.push\", _, B), matches(B, \"agent/{agent}/.*\").\n"
	if err := add("", good); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ client, want string }{
		{strings.Replace(good, "git.push", "git.pusj", 1), `config: clients.claude.policy: line 2: there is no operation "git.pusj"`},
		{"    policy: \"alow().\"\n", "config: clients.claude.policy: the policy has no allow()"},
		{"    policy: \"allow(\"\n", "config: clients.claude.policy: line 1:"},
	} {
		if err := add("", tc.client); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("got %v, want %s", err, tc.want)
		}
	}
	// v0.9.0-rc.1 had one for all clients. Left out silently, its denies would be gone.
	if err := add("policy: |\n  deny() :- request(\"git.push\", \"acme/widgets\", \"main\").\n", good); err == nil || !strings.Contains(err.Error(), "strict YAML decoding failed") {
		t.Errorf("a policy for all clients: %v", err)
	}
}

// The policies in examples/baxter.yaml are commented out, but have to work.
func TestExamplePolicies(t *testing.T) {
	text := string(loadFilledExampleGatewayYAML(t))
	_, client, ok := strings.Cut(text, "    # policy: |\n")
	if !ok {
		t.Fatal("the example has no policy for a client")
	}
	var policy strings.Builder
	for line := range strings.Lines(client) {
		line, ok := strings.CutPrefix(line, "    #   ")
		if !ok {
			break
		}
		policy.WriteString("      " + line)
	}
	if !strings.Contains(policy.String(), `request("secret.redeem", Ref)`) || !strings.Contains(policy.String(), `request("secret.delete", Ref)`) {
		t.Errorf("no rules for an agent's own secrets:\n%s", policy.String())
	}
	text = strings.Replace(text, "\nclients:\n  claude:\n", "\nclients:\n  claude:\n    policy: |\n"+policy.String(), 1)
	if _, err := ParseStrict([]byte(text)); err != nil {
		t.Error(err)
	}
}
