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
	const good = "    policy: |\n      # Never\n      deny() :- request(\"git.push\", \"github.com/acme/widgets\", \"main\").\n      allow() :- request(\"git.push\", _, B), matches(B, \"agent/{agent}/.*\").\n"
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
	// Rules that a model decides need one, and others do not.
	const model = "policy-agent:\n  intents: true\n  api-key: key\n"
	for rule, needs := range map[string]bool{"auto": true, "approval": false} {
		client := "    policy: |\n      " + rule + "() :- request(\"git.push\", \"github.com/acme/widgets\").\n"
		if err := add("", client); (err != nil) != needs || needs && !strings.Contains(err.Error(), "auto() needs a model") {
			t.Errorf("%s without a decider: %v", rule, err)
		}
		if err := add(model, client); err != nil {
			t.Errorf("%s with a decider: %v", rule, err)
		}
	}
	// v0.9.0-rc.1 had one for all clients. Left out silently, its denies would be gone.
	if err := add("policy: |\n  deny() :- request(\"git.push\", \"github.com/acme/widgets\", \"main\").\n", good); err == nil || !strings.Contains(err.Error(), "strict YAML decoding failed") {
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
	if _, err := ParseStrict([]byte(text + "\npolicy-agent:\n  intents: true\n  api-key: key\n")); err != nil {
		t.Error(err)
	}
}

// decider-method chooses between the two ways to decide under an intent.
func TestDeciderMethod(t *testing.T) {
	example := string(loadFilledExampleGatewayYAML(t))
	parse := func(entry, extra string) (*Config, error) {
		text := strings.Replace(example, "\n  boxes: [\"idp:gateway-ops\"]\n", "\n  boxes:\n    approvers: [\"idp:gateway-ops\", decider]\n"+entry, 1)
		return ParseStrict([]byte(text + "\ndecider:\n  api-key: key\n" + extra))
	}
	for _, tc := range []struct{ entry, extra, problem string }{
		{"", "", ""},
		{"    decider-method: decide\n    decider-min-confidence: 0.5\n", "", ""},
		{"    decider-method: auto\n", "", ""},
		{"    decider-method: auto\n", "  policy:\n    model: other\n    effort: high\n    endpoint: https://x.example/v1\n", ""},
		{"    decider-method: judge\n", "", "strict YAML decoding failed"},
		{"    decider-method: auto\n    decider-min-confidence: 0.5\n", "", "decider-min-confidence"},
		{"", "  policy:\n    endpoint: http://x.example\n", "policy.endpoint"},
		{"", "  policy:\n    effort: \"very high\"\n", "policy.effort"},
	} {
		c, err := parse(tc.entry, tc.extra)
		if tc.problem == "" && err != nil || tc.problem != "" && (err == nil || !strings.Contains(err.Error(), tc.problem)) {
			t.Errorf("%q %q: %v, want %q", tc.entry, tc.extra, err, tc.problem)
		}
		if err == nil {
			if p := c.Decider.EffectivePolicy(); p.Model == "" || p.Effort == "" || !strings.HasPrefix(p.Endpoint, "https://") {
				t.Errorf("settings %+v", p)
			}
		}
	}
}

func TestPolicyAgentSources(t *testing.T) {
	example := string(loadFilledExampleGatewayYAML(t))
	text := strings.Replace(example, "\nclients:\n  claude:\n", "\nclients:\n  claude:\n    policy: |\n      auto() :- request(\"git.push\").\n", 1)
	for _, tc := range []struct {
		options       string
		intents, chat bool
		problem       string
	}{
		{"  intents: true\n", true, false, ""},
		{"  t3: {socket: /run/t3.sock}\n", false, true, ""},
		{"  t3: {socket: /run/t3.sock}\n  intents: true\n", true, true, ""},
		{"", false, false, "enable intents"},
		{"  t3: {socket: relative}\n", false, false, "absolute path"},
		{"  intents: true\n  max-calls-per-minute: 0\n", false, false, "max-calls-per-minute"},
		{"  intents: true\n  endpoint: http://example.org\n", false, false, "HTTPS"},
	} {
		cfg, err := ParseStrict([]byte(text + "\npolicy-agent:\n  api-key: sample\n" + tc.options))
		if tc.problem != "" {
			if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("%s: %v, want %s", tc.options, err, tc.problem)
			}
		} else if err != nil || cfg.HasIntentApprover("claude") != tc.intents || cfg.HasConversation() != tc.chat {
			t.Errorf("wrong sources for %s: %v", tc.options, err)
		}
	}
}
