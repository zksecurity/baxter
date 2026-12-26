package gitgw

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/sshgw"
	"github.com/zksecurity/baxter/internal/testfixture/sshtest"
)

func actions(t *testing.T, logs string) (out []map[string]any) {
	t.Helper()
	for line := range strings.Lines(logs) {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["msg"] == "action" {
			out = append(out, entry)
		}
	}
	return out
}

// withoutActions returns the entries that only have confirmed names.
func withoutActions(logs string) string {
	var out strings.Builder
	for line := range strings.Lines(logs) {
		if !strings.Contains(line, `"msg":"action"`) {
			out.WriteString(line)
		}
	}
	return out.String()
}

// The log has what each push was about, also if it was refused.
func TestActionLogOfPushes(t *testing.T) {
	e := newConcEnv(t, "alice")
	other := strings.Repeat("1", 40)
	push := func(updates ...string) string {
		var out sshtest.SyncBuffer
		e.h.log = auditlog.New(&out, 10)
		stream := ""
		for i, update := range updates {
			if i == 0 {
				update += "\x00report-status"
			}
			stream += testPktLine(update + "\n")
		}
		runRawExec(t, e.h, sshgw.GitExecRequest{SessionID: "alice", Command: "git-receive-pack '" + concOwner + "/" + concRepo + ".git'"},
			true, []byte(stream+"0000"))
		return out.String()
	}
	type want struct{ operation, kind, name, reason string }
	for name, tc := range map[string]struct {
		updates []string
		want    []want
	}{
		"kinds, refused": {[]string{
			e.mainOID + " " + other + " refs/heads/main",
			e.mainOID + " " + zeroOID + " refs/heads/old",
			zeroOID + " " + other + " refs/tags/v1",
			other + " " + e.mainOID + " refs/tags/v2",
			other + " " + zeroOID + " refs/tags/v3",
		}, []want{
			{"git.push", "branch", "main", "access_denied"},
			{"git.delete_branch", "branch", "old", "delete_denied"},
			{"git.create_tag", "tag", "v1", "tag_denied"},
			{"git.move_tag", "tag", "v2", "tag_update_denied"},
			{"git.delete_tag", "tag", "v3", "delete_denied"},
		}},
		"another namespace": {[]string{zeroOID + " " + other + " refs/notes/a\\b"},
			[]want{{"git.push", "ref", `refs/notes/a\\b`, "disallowed_ref"}}},
	} {
		got := actions(t, push(tc.updates...))
		if len(got) != len(tc.want) {
			t.Errorf("%s: %d entries: %v", name, len(got), got)
			continue
		}
		for i, w := range tc.want {
			g := got[i]
			if g["operation"] != w.operation || g[w.kind] != w.name || g["reason"] != w.reason || g["target"] != concOwner+"/"+concRepo ||
				g["session"] != "alice" || g["result"] == "ok" {
				t.Errorf("%s: %v, want %v", name, g, w)
			}
		}
	}

	var many []string
	for i := range maxLoggedRefs + 5 {
		many = append(many, fmt.Sprintf("%s %s refs/heads/b%d", zeroOID, other, i))
	}
	if got := actions(t, push(many...)); len(got) != maxLoggedRefs {
		t.Errorf("%d entries for one push", len(got))
	}
}

func TestActionLogOfAllowedPush(t *testing.T) {
	e := newConcEnv(t, "alice")
	var out sshtest.SyncBuffer
	e.h.log = auditlog.New(&out, 10)
	ref := concRef("alice", "topic")
	if out, err := e.push("alice", e.mainOID, ref); err != nil {
		t.Fatal(out, err)
	}
	e.assertHandlersReturned()
	got := actions(t, out.String())
	if len(got) != 1 || got[0]["operation"] != "git.push" || got[0]["branch"] != strings.TrimPrefix(ref, "refs/heads/") || got[0]["result"] != "ok" || got[0]["creates"] != true {
		t.Errorf("%v", got)
	}
}
