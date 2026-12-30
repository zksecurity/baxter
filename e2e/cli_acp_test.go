//go:build e2e && linux

package e2e_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Exercise both ACP resume paths with the real agents, an empty home and
// a Chat Completions server on loopback. Nothing here needs a model key.
func TestIntegrationRealACP(t *testing.T) {
	for _, name := range []string{"opencode", "copilot"} {
		t.Run(name, func(t *testing.T) {
			variable := "BAXTER_TEST_" + strings.ToUpper(name)
			r, url := newRealCLI(t, name, variable, acpModel)
			flags := []string{"--ro", os.Getenv(variable)}
			set := func(k, v string) {
				r.env = append(r.env, k+"="+v)
				flags = append(flags, "--env", k)
			}
			set("DO_NOT_TRACK", "1")
			switch name {
			case "opencode":
				set("OPENCODE_DISABLE_AUTOUPDATE", "true")
				set("OPENCODE_DISABLE_MODELS_FETCH", "true")
				set("OPENCODE_DISABLE_DEFAULT_PLUGINS", "true")
				set("OPENCODE_CONFIG_CONTENT", fmt.Sprintf(`{
					"model":"fixture/test-model", "small_model":"fixture/test-model",
					"permission":{"*":"ask"}, "enabled_providers":["fixture"],
					"provider":{"fixture":{"npm":"@ai-sdk/openai-compatible", "name":"Fixture",
						"options":{"baseURL":%q,"apiKey":"fixture"}, "models":{"test-model":{"name":"Fixture"}}}}
				}`, url+"/v1"))
				flags = append(flags, "--", name, "acp")
			case "copilot":
				set("COPILOT_DISABLE_AUTO_UPDATE", "true")
				set("COPILOT_OFFLINE", "true")
				set("COPILOT_PROVIDER_TYPE", "openai")
				set("COPILOT_PROVIDER_BASE_URL", url+"/v1")
				set("COPILOT_PROVIDER_API_KEY", "fixture")
				set("COPILOT_MODEL", "test-model")
				flags = append(flags, "--", name, "--acp", "--stdio")
			}

			term, id := r.start(t, true, "acp", flags...)
			term.typed("first message\r")
			term.expect("fixture response")
			term.expect("ready")
			term.quit()
			term = r.resume(t, id)
			term.typed("use the tool\r")
			term.expect("/allow 1")
			term.expect("printf")
			term.typed("/allow 1\r")
			term.expect("fixture response")
			term.expect("ready")
			term.quit()

			want := []string{"user: first message", "agent: fixture response", "user: use the tool", "agent: fixture response"}
			if got := r.journal(t, id); !slices.Equal(got, want) {
				t.Fatalf("journal after resume and a tool request: %q", got)
			}
		})
	}
}

func acpModel(w http.ResponseWriter, body map[string]any, last string) {
	delta := map[string]any{"role": "assistant", "content": "fixture response"}
	finish := "stop"
	if tools, _ := body["tools"].([]any); len(tools) > 0 && strings.Contains(last, "use the tool") {
		tool := "bash"
		for _, raw := range tools {
			info := raw.(map[string]any)["function"].(map[string]any)
			if info["name"] == "shell" {
				tool = "shell"
			}
		}
		fn := map[string]string{"name": tool, "arguments": `{"command":"printf 'fixture'","description":"Print fixture"}`}
		delta = map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{
			"index": 0, "id": "call_1", "type": "function", "function": fn,
		}}}
		finish = "tool_calls"
	}
	w.Header().Set("Content-Type", "text/event-stream")
	for _, choice := range []map[string]any{
		{"index": 0, "delta": delta, "finish_reason": nil},
		{"index": 0, "delta": struct{}{}, "finish_reason": finish},
	} {
		block, _ := json.Marshal(map[string]any{"id": "chatcmpl-1", "object": "chat.completion.chunk",
			"created": time.Now().Unix(), "model": body["model"], "choices": []any{choice}})
		fmt.Fprintf(w, "data: %s\n\n", block)
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}
