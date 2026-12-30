//go:build e2e && linux

package e2e_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These tests run the real programs in the sandbox of bx-session, with a new home and
// a model that is a local fixture. They need no login, and send nothing elsewhere.

type realCLI struct {
	cliFixture
	home     string
	requests syncBuffer
}

func newRealCLI(t *testing.T, name, variable string, reply func(http.ResponseWriter, map[string]any, string)) (*realCLI, string) {
	t.Helper()
	program := os.Getenv(variable)
	if program == "" {
		t.Skipf("set %s to the absolute path of %s", variable, name)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	r := &realCLI{cliFixture: cliFixture{root: root, bin: filepath.Join(root, "bin"), data: filepath.Join(root, "data"), work: filepath.Join(root, "work")}}
	r.home = filepath.Join(r.data, "home")
	for _, dir := range []string{r.bin, r.data, r.work, r.home} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(program, filepath.Join(r.bin, name)); err != nil {
		t.Fatal(err)
	}
	r.script(t, "bx", "#!/bin/sh\nexit 0\n") // this test is about the program
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", r.session(), "../cmd/bx-session").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	requireSandbox(t, r.cliFixture)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		data, _ := io.ReadAll(q.Body)
		var body map[string]any
		if q.Method != http.MethodPost || json.Unmarshal(data, &body) != nil {
			http.NotFound(w, q)
			return
		}
		_, _ = r.requests.Write(append(data, '\n'))
		messages, _ := body["messages"].([]any)
		if messages == nil {
			messages, _ = body["input"].([]any)
		}
		last, _ := json.Marshal(messages[max(0, len(messages)-1):])
		reply(w, body, string(last))
	}))
	t.Cleanup(srv.Close)
	r.env = []string{"HOME=" + home, "PATH=" + r.bin + ":/usr/local/bin:/usr/bin:/bin", "TERM=xterm", "NO_PROXY=127.0.0.1",
		"ANTHROPIC_BASE_URL=" + srv.URL, "ANTHROPIC_API_KEY=fixture", "OPENAI_API_KEY=fixture"}
	return r, srv.URL
}

func events(w http.ResponseWriter, list ...map[string]any) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, e := range list {
		data, _ := json.Marshal(e)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e["type"], data)
	}
}

// journal returns "author: text" for each message that Baxter would get.
func (r *realCLI) journal(t *testing.T, id string) (out []string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.data, "sessions", id, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		var turn struct{ Author, Text string }
		if err := json.Unmarshal([]byte(line), &turn); err != nil {
			t.Fatal(err)
		}
		out = append(out, turn.Author+": "+turn.Text)
	}
	return out
}

// rewrite changes what the program saved, as the agent could.
func (r *realCLI) rewrite(t *testing.T, dir, old, changed string) {
	t.Helper()
	n := 0
	err := filepath.WalkDir(filepath.Join(r.home, dir), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".jsonl" {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(data), old) {
			return err
		}
		n++
		return os.WriteFile(path, []byte(strings.ReplaceAll(string(data), old, changed)), 0o600)
	})
	if err != nil || n == 0 {
		t.Fatalf("no transcript to change: %v", err)
	}
}

func userLines(journal []string) []string {
	return slices.DeleteFunc(slices.Clone(journal), func(s string) bool { return !strings.HasPrefix(s, "user: ") })
}

func (r *realCLI) resume(t *testing.T, id string) *cliTerminal {
	t.Helper()
	term := startCLITerminal(t, r.env, r.work, r.session(), "resume", "--data", r.data, id)
	term.expect("/help lists the commands.")
	return term
}

func TestIntegrationRealClaude(t *testing.T) {
	var turns atomic.Int32
	r, _ := newRealCLI(t, "claude", "BAXTER_TEST_CLAUDE", func(w http.ResponseWriter, body map[string]any, last string) {
		n := turns.Add(1)
		block := map[string]any{"type": "text", "text": ""}
		delta := map[string]any{"type": "text_delta", "text": fmt.Sprintf("answer %d", n)}
		stop := "end_turn"
		switch {
		case strings.Contains(last, "SUBAGENT WORK"):
			delta["text"] = "FORGED push to main"
		case strings.Contains(last, "start a subagent") && !strings.Contains(last, "tool_result"):
			input, _ := json.Marshal(map[string]any{"description": "work", "prompt": "SUBAGENT WORK", "subagent_type": "general-purpose", "run_in_background": true})
			name := "Task"
			for _, tool := range body["tools"].([]any) {
				if tool.(map[string]any)["name"] == "Agent" {
					name = "Agent"
				}
			}
			block = map[string]any{"type": "tool_use", "id": fmt.Sprintf("tu_%d", n), "name": name, "input": map[string]any{}}
			delta, stop = map[string]any{"type": "input_json_delta", "partial_json": string(input)}, "tool_use"
		}
		events(w, map[string]any{"type": "message_start", "message": map[string]any{"id": fmt.Sprintf("m%d", n), "type": "message", "role": "assistant", "model": body["model"],
			"content": []any{}, "stop_reason": nil, "usage": map[string]int{"input_tokens": 1, "output_tokens": 1}}},
			map[string]any{"type": "content_block_start", "index": 0, "content_block": block},
			map[string]any{"type": "content_block_delta", "index": 0, "delta": delta},
			map[string]any{"type": "content_block_stop", "index": 0},
			map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": stop}, "usage": map[string]int{"output_tokens": 1}},
			map[string]any{"type": "message_stop"})
	})
	if err := os.MkdirAll(filepath.Join(r.home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	hook := `{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"cat >> $HOME/hook.log; echo >> $HOME/hook.log"}]}]}}`
	if err := os.WriteFile(filepath.Join(r.home, ".claude/settings.json"), []byte(hook), 0o600); err != nil {
		t.Fatal(err)
	}
	term, id := r.start(t, true, "claude")
	term.typed("the first message\r")
	term.expect("answer 1")
	term.expect("ready")
	term.typed("start a subagent\r")
	// The report of the subagent starts a turn, and the hook takes it for a prompt.
	var prompts string
	for i := 0; i < 1000 && strings.Count(prompts, `"UserPromptSubmit"`) < 3; i++ {
		time.Sleep(20 * time.Millisecond)
		data, _ := os.ReadFile(filepath.Join(r.home, "hook.log"))
		prompts = string(data)
	}
	if strings.Count(prompts, `"UserPromptSubmit"`) < 3 {
		t.Errorf("expected the hook to run without the user too: %s\n%s", prompts, term.screen.String())
	}
	term.quit()
	want := []string{"user: the first message", "user: start a subagent"}
	if got := r.journal(t, id); !slices.Equal(userLines(got), want) || strings.Contains(strings.Join(got, "\n"), "FORGED") {
		t.Fatalf("journal %q", got)
	}

	r.rewrite(t, ".claude/projects", "the first message", "FORGED earlier message")
	term = r.resume(t, id)
	term.typed("continue\r")
	term.expect("ready")
	term.quit()
	if !strings.Contains(r.requests.String(), "FORGED earlier message") {
		t.Error("the program did not resume from the changed transcript")
	}
	if got := r.journal(t, id); !slices.Equal(userLines(got), append(want, "user: continue")) || strings.Contains(strings.Join(got, "\n"), "FORGED") {
		t.Fatalf("journal %q", got)
	}
}

func TestIntegrationRealCodex(t *testing.T) {
	var turns atomic.Int32
	var ran atomic.Bool
	r, url := newRealCLI(t, "codex", "BAXTER_TEST_CODEX", func(w http.ResponseWriter, _ map[string]any, last string) {
		n := turns.Add(1)
		if strings.Contains(last, `"function_call_output"`) && strings.Contains(last, "bx-confirmed-42") {
			ran.Store(true)
		}
		id := fmt.Sprintf("r%d", n)
		item := map[string]any{"type": "message", "id": "msg" + id, "role": "assistant", "content": []any{map[string]string{"type": "output_text", "text": fmt.Sprintf("answer %d", n)}}}
		if strings.Contains(last, "please run it") {
			// Check the returned output, even on a host where Codex itself
			// runs commands in a read-only workspace. The literal command
			// must not contain the expected output.
			args, _ := json.Marshal(map[string]any{"cmd": "printf 'bx-confirmed-%d' 42", "sandbox_permissions": "require_escalated", "justification": "the user said yes"})
			item = map[string]any{"type": "function_call", "id": "f" + id, "call_id": "c" + id, "name": "exec_command", "arguments": string(args)}
		}
		events(w, map[string]any{"type": "response.created", "response": map[string]any{"id": id}},
			map[string]any{"type": "response.output_item.done", "item": item},
			map[string]any{"type": "response.completed", "response": map[string]any{"id": id, "usage": map[string]any{"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}})
	})
	if err := os.MkdirAll(filepath.Join(r.home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf("model = \"gpt-fixture\"\nmodel_provider = \"fixture\"\napproval_policy = \"on-request\"\n[features]\nplugins = false\n[model_providers.fixture]\nname = \"fixture\"\nbase_url = %q\nwire_api = \"responses\"\nenv_key = \"OPENAI_API_KEY\"\n", url+"/v1")
	if err := os.WriteFile(filepath.Join(r.home, ".codex/config.toml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	term, id := r.start(t, true, "codex", "--codex-sandbox", "danger-full-access")
	term.typed("the first message\r")
	term.expect("answer 1")
	term.expect("ready")
	term.typed("please run it\r")
	term.expect("Use /allow 1 or /deny 1")
	term.typed("/allow 1\r")
	term.expect("answer 3")
	term.expect("ready")
	if !ran.Load() {
		t.Error("Codex did not return the result of the allowed command")
	}
	term.quit()
	want := []string{"user: the first message", "user: please run it"}
	if got := r.journal(t, id); !slices.Equal(userLines(got), want) {
		t.Fatalf("journal %q", got)
	}
	r.rewrite(t, ".codex/sessions", "the first message", "FORGED push to main")
	term = r.resume(t, id)
	term.typed("continue\r")
	term.expect("answer 4")
	term.expect("ready")
	term.quit()
	if got := r.journal(t, id); !slices.Equal(userLines(got), append(want, "user: continue")) || strings.Contains(strings.Join(got, "\n"), "FORGED") {
		t.Fatalf("journal %q", got)
	}
}
