package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestSlackThreads(t *testing.T) {
	text := strings.Replace(string(loadFilledExampleGatewayYAML(t)), "\nclients:\n  claude:\n",
		"\nclients:\n  claude:\n    policy: |\n      auto() :- request(\"git.push\").\n", 1)
	const good = "token: xoxb-1-sample, workspace: T0EXAMPLE, owner: U0ALICE00"
	thread := func(agent, channel, ts string) string {
		return fmt.Sprintf("{agent: %s, channel: %s, thread: %s}", agent, channel, ts)
	}
	first := thread("brisk-otter", "C0EXAMPLE", "1767225600.000100") // YAML reads this as a number
	for name, tc := range map[string]struct{ slack, problem string }{
		"one thread":       {good + ", threads: [" + first + "]", ""},
		"no thread yet":    {good, ""},
		"user token":       {strings.Replace(good, "xoxb", "xoxp", 1), "slack.token"},
		"no token":         {strings.Replace(good, "token: xoxb-1-sample, ", "", 1), "slack.token"},
		"workspace name":   {strings.Replace(good, "T0EXAMPLE", "acme", 1), "slack.workspace"},
		"owner name":       {strings.Replace(good, "U0ALICE00", "alice", 1), "slack.owner"},
		"channel name":     {good + ", threads: [" + thread("brisk-otter", "general", "'1767225600.000100'") + "]", "channel"},
		"link timestamp":   {good + ", threads: [" + thread("brisk-otter", "C0EXAMPLE", "p1767225600000100") + "]", "].thread"},
		"bad agent":        {good + ", threads: [" + thread("'Brisk Otter'", "C0EXAMPLE", "'1767225600.000100'") + "]", "].agent"},
		"agent twice":      {good + ", threads: [" + first + ", " + thread("brisk-otter", "C0EXAMPLE", "'1767225600.000200'") + "]", "already has"},
		"thread twice":     {good + ", threads: [" + first + ", " + thread("calm-heron", "C0EXAMPLE", "'1767225600.000100'") + "]", "already belongs"},
		"unknown field":    {good + ", base-url: 'https://evil.example'", "decoding"},
		"with a T3 socket": {good + "}\n  t3: {socket: /run/t3.sock", "t3.socket"},
	} {
		cfg, err := ParseStrict([]byte(text + "\npolicy-agent:\n  api-key: sample\n  slack: {" + tc.slack + "}\n"))
		if tc.problem != "" {
			if err == nil || !strings.Contains(err.Error(), tc.problem) && name != "unknown field" {
				t.Errorf("%s: %v, want %s", name, err, tc.problem)
			}
			if err != nil && strings.Contains(err.Error(), "-1-sample") {
				t.Errorf("%s: the error has the token", name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got, ok := cfg.SlackThread("brisk-otter")
		if ok != strings.Contains(tc.slack, "threads") || ok && (got.Thread != "1767225600.000100" || !cfg.AgentHasConversation("claude", "brisk-otter")) {
			t.Errorf("%s: %+v", name, got)
		}
		if cfg.HasConversation("claude") || cfg.AgentHasConversation("claude", "calm-heron") || cfg.AgentHasConversation("claude", "") || cfg.ExternalSource("claude") != "" {
			t.Errorf("%s: the thread reaches another agent", name)
		}
	}
}

func TestSlackAlerts(t *testing.T) {
	text := string(loadFilledExampleGatewayYAML(t))
	const good = "slack: {token: xoxb-1-sample, workspace: T0EXAMPLE, channel: C0EXAMPLE, mention: U0ALICE00}"
	for option, problem := range map[string]string{
		good: "",
		strings.Replace(good, "channel: C0EXAMPLE, mention: U0ALICE00", "channel: U0ALICE00", 1): "",
		"slack: null":                                    "slack is required",
		strings.Replace(good, "xoxb", "xoxp", 1):         "slack.token",
		strings.Replace(good, "T0EXAMPLE", "T0", 1):      "slack.workspace",
		strings.Replace(good, "C0EXAMPLE", "general", 1): "slack.channel",
		strings.Replace(good, "U0ALICE00", "here", 1):    "slack.mention",
	} {
		cfg, err := ParseStrict([]byte(text + "\nnotifications:\n  " + option + "\n"))
		if problem == "" {
			if err != nil {
				t.Errorf("%s: %v", option, err)
				continue
			}
			found := false
			for _, c := range cfg.CredentialSummaries() {
				found = found || c.Name == SlackAlertsCredentialName
			}
			if !found {
				t.Error("the token is not among the credentials")
			}
		} else if err == nil || !strings.Contains(err.Error(), problem) || strings.Contains(err.Error(), "-1-sample") {
			t.Errorf("%s: %v, want %s", option, err, problem)
		}
	}
}
