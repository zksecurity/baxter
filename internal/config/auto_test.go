package config

import (
	"strings"
	"testing"
)

func TestAuto(t *testing.T) {
	example := string(loadFilledExampleGatewayYAML(t))
	const agent = "  model:\n    name: gpt-6-luna\n    api-key: key\n"
	const chats = "  t3code:\n    url: https://t3.example/mcp\n    token: tok\n"
	const shadow = "auto:\n  mode: shadow\n"
	for _, tc := range []struct{ add, problem string }{
		{"", ""},
		{"auto:\n  mode: off\n", ""},
		{"auto:\n  mode: \"off\"\n" + agent, ""}, // the rest can stay in place
		{shadow, ""},
		{shadow + agent + chats, ""},
		{strings.Replace(shadow, "shadow", "on", 1) + agent + chats, "not available yet"},
		{"auto:\n  mode: maybe\n", "off or shadow"},
		{shadow + agent, "belong together"},
		{shadow + chats, "belong together"},
		{shadow + chats + strings.Replace(agent, "gpt-6-luna", `""`, 1), "auto.model.name"},
		{shadow + chats + strings.Replace(agent, "key: key", `key: ""`, 1), "auto.model.api-key"},
		{shadow + chats + agent + "    endpoint: http://x\n", "auto.model.endpoint"},
		{shadow + chats + agent + "    max-calls-per-hour: -1\n", "max-calls-per-hour"},
		{shadow + agent + strings.Replace(chats, "https", "http", 1), "auto.t3code.url"},
		{shadow + agent + strings.Replace(chats, "tok\n", "\"\"\n", 1), "auto.t3code.token"},
	} {
		_, err := ParseStrict([]byte(example + "\n" + under("permissions", tc.add)))
		if tc.problem == "" && err != nil || tc.problem != "" && (err == nil || !strings.Contains(err.Error(), tc.problem)) {
			t.Errorf("%q: %v, want %q", tc.add, err, tc.problem)
		}
	}
	c := &Config{Permissions: PermissionsConfig{Auto: AutoConfig{Mode: AutoShadow}}}
	if err := c.validateAuto(); err == nil || !strings.Contains(err.Error(), "name-state-dir") {
		t.Errorf("without a folder for the log: %v", err)
	}
}

// under puts YAML below a key.
func under(key, yaml string) string {
	if yaml == "" {
		return ""
	}
	return key + ":\n  " + strings.ReplaceAll(strings.TrimSuffix(yaml, "\n"), "\n", "\n  ") + "\n"
}
