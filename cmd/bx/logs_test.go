package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCLILogsRejectsAmbiguousScope(t *testing.T) {
	for _, args := range [][]string{
		{"--agent", ""}, {"--agent", "*"}, {"--agent", "Bad ID"},
		{"--self", "--agent", "one"}, {"--agent", "one", "--agent", "two"}, {"--self=false"},
	} {
		var stderr strings.Builder
		if got := runLogs(t.Context(), args, cliOptions{stderr: &stderr}); got != exitUsage {
			t.Errorf("bx logs %q: exit %v, want usage", args, got)
		}
	}
}

func TestCLILogs(t *testing.T) {
	cg := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	reader, other := t.TempDir(), t.TempDir()
	names := map[string]string{}
	for _, dir := range []string{reader, other} {
		code, out, errOut := cg.execCLI(t, context.Background(), dir, true, "", "init")
		if code != exitOK {
			t.Fatalf("bx init: code=%d err=%q", code, errOut)
		}
		names[dir] = extractField(t, out, "name: ")
		cg.Advance(time.Second)
	}
	// Include a pending request by a different identity in the audit stream.
	otherCode, receipt, otherErr := cg.execCLI(t, t.Context(), other, false, cliSignRule, "request", "--policy", "-")
	if otherCode != exitPending {
		t.Fatalf("other agent policy: %s %s", receipt, otherErr)
	}
	otherRequest := extractField(t, receipt, "request_id: ")
	code, out, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs")
	if code != exitError || out != "" || !strings.Contains(errOut, "grant_missing") ||
		!strings.Contains(errOut, "bx request --policy") {
		t.Fatalf("bx logs without a grant: code=%d out=%q err=%q", code, out, errOut)
	}
	for dir, args := range map[string][]string{
		reader: {"logs", "--self"},
		other:  {"logs", "--agent", names[other]},
	} {
		code, out, errOut := cg.execCLI(t, t.Context(), reader, false, "", args...)
		rule := `allow() :- request("baxter.logs", "` + names[dir] + `").`
		if code != exitError || out != "" || !strings.Contains(errOut, rule) || strings.Contains(errOut, `request("baxter.logs")`) {
			t.Errorf("%v without approval: code=%d, want help for %s, got %q", args, code, rule, errOut)
		}
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs", "--until", "1h"); code != exitUsage || errOut == "" {
		t.Fatalf("bx logs with an unknown flag: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs", "--since", "soon"); code != exitUsage || errOut == "" {
		t.Fatalf("bx logs with a bad time: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs", "extra"); code != exitUsage || errOut == "" {
		t.Fatalf("bx logs with an argument: code=%d err=%q", code, errOut)
	}

	code, out, _ = cg.execCLI(t, context.Background(), reader, false, `allow() :- request("baxter.logs").`, "request", "--policy", "-")
	if code != exitPending {
		t.Fatalf("log review: code=%d out=%q, want pending approval", code, out)
	}
	if err := cg.approvePendingRequest(extractField(t, out, "request_id: ")); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), reader, false, "", "logs")
	if code != exitOK || errOut != "" || !strings.HasSuffix(out, "\n") {
		t.Fatalf("bx logs: code=%d err=%q out=%q", code, errOut, out)
	}
	sawOtherAgent := false
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("bx logs line %q is not JSON: %v", line, err)
		}
		if entry["msg"] == "request_created" && entry["request"] == otherRequest {
			sawOtherAgent = true
		}
	}
	if !sawOtherAgent {
		t.Fatalf("bx logs does not show the other agent's review: %s", out)
	}
	for dir, args := range map[string][]string{
		reader: {"logs", "--self"},
		other:  {"logs", "--agent", names[other], "--since", "1h"},
	} {
		code, out, errOut := cg.execCLI(t, t.Context(), reader, false, "", args...)
		if code != exitOK || errOut != "" || out == "" {
			t.Fatalf("%v: code %d, err=%q", args, code, errOut)
		}
		for line := range strings.Lines(out) {
			var entry struct {
				AgentID string `json:"agent_id"`
			}
			if err := json.Unmarshal([]byte(line), &entry); err != nil || entry.AgentID != names[dir] {
				t.Fatalf("%v returned an entry for %q, want %q (%v)", args, entry.AgentID, names[dir], err)
			}
		}
	}
	if code, out, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs", "--since", "1h"); code != exitOK || !strings.Contains(out, "request_created") {
		t.Fatalf("bx logs --since 1h: code=%d err=%q", code, errOut)
	}
	if code, out, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs", "--since", "30d"); code != exitError || out != "" || !strings.Contains(errOut, "-log-dir") {
		t.Fatalf("bx logs beyond what Baxter keeps: code=%d err=%q", code, errOut)
	}
}

// bx logs escapes terminal controls and invisible format characters in the
// Baxter's lines, keeps one JSON line per entry, and says on stderr, not in
// the output, when Baxter dropped the oldest entries.
func TestCLILogsEscapesAndNotesTruncation(t *testing.T) {
	cg := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if code, _, errOut := cg.execCLI(t, context.Background(), dir, true, "", "init"); code != exitOK {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	// Raw runes Baxter's JSON encoder leaves unescaped: a BiDi
	// override, a C1 control (CSI) and DEL.
	body := "{\"msg\":\"first\",\"ref\":\"a\u202eb\"}\n{\"msg\":\"second\",\"x\":\"\u009b31m\u007f\"}\n"
	const want = `{"msg":"first","ref":"a\u202eb"}` + "\n" + `{"msg":"second","x":"\u009b31m\u007f"}` + "\n"

	for _, truncated := range []bool{false, true} {
		cg.mu.Lock()
		cg.overrideLogs, cg.overrideLogsTruncated = []byte(body), truncated
		cg.mu.Unlock()
		code, out, errOut := cg.execCLI(t, context.Background(), dir, false, "", "logs")
		if code != exitOK || out != want {
			t.Fatalf("bx logs (truncated=%v): code=%d out=%q, want %q", truncated, code, out, want)
		}
		for i, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			var entry map[string]any
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Fatalf("escaped line %d %q is not JSON: %v", i, line, err)
			}
			if i == 0 && entry["ref"] != "a\u202eb" {
				t.Fatalf("escaped line decodes to %q, want the original value", entry["ref"])
			}
		}
		const note = "bx logs: the oldest entries of this time were dropped by Baxter's size limit\n"
		if truncated && errOut != note || !truncated && errOut != "" {
			t.Fatalf("bx logs (truncated=%v) stderr = %q", truncated, errOut)
		}
	}
}
