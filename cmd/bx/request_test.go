package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIRequestPolicy(t *testing.T) {
	cg := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if code, _, errOut := cg.execCLI(t, context.Background(), dir, true, "", "init"); code != exitOK {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	file := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := file("good.dl", "# Read the docs\nallow() :- request(\"github.read\", \"example/repo\").\n")
	for name, tc := range map[string]struct {
		args  []string
		stdin string
		want  string
	}{
		"nothing":            {nil, "", "--policy <file>, --intent <file> or both"},
		"an argument":        {[]string{good}, "", "unexpected argument"},
		"both from stdin":    {[]string{"--policy", "-", "--intent", "-"}, "x", "only one file"},
		"no such file":       {[]string{"--policy", filepath.Join(dir, "none")}, "", "cannot read"},
		"an empty file":      {[]string{"--policy", file("empty.dl", " \n")}, "", "empty"},
		"a wrong operation":  {[]string{"--policy", "-"}, `allow() :- request("git.pusch", "github.com/example/repo").`, "git.pusch"},
		"for the config":     {[]string{"--policy", "-"}, `auto() :- request("github.read", "example/repo").`, "auto()"},
		"hidden characters":  {[]string{"--policy", "-"}, "# read \u202eonly\nallow().", "hidden characters"},
		"a file that is big": {[]string{"--policy", file("big.dl", strings.Repeat("# x\n", 10000))}, "", "longer than"},
	} {
		code, out, errOut := cg.execCLI(t, context.Background(), dir, false, tc.stdin, append([]string{"request"}, tc.args...)...)
		if code != exitUsage || out != "" || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: code=%d out=%q err=%q", name, code, out, errOut)
		}
	}
	code, out, errOut := cg.execCLI(t, context.Background(), dir, false, "", "request", "--policy", good)
	if code != exitPending || !strings.Contains(out, "approval_url: ") {
		t.Fatalf("bx request: code=%d out=%q err=%q", code, out, errOut)
	}
	if err := cg.approvePendingRequest(extractField(t, out, "request_id: ")); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := cg.execCLI(t, context.Background(), dir, false, "", "wait"); code != exitOK || !strings.Contains(out, "approved") {
		t.Errorf("bx wait: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, _ := cg.execCLI(t, context.Background(), dir, false, "", "intent", "list"); code != exitOK || !strings.Contains(out, "policy=true") {
		t.Errorf("bx intent list: code=%d out=%q", code, out)
	}
	if code, out, errOut := cg.execCLI(t, context.Background(), dir, false, "", "docs", "policy"); code != exitOK || !strings.Contains(out, "git.push") {
		t.Errorf("bx docs policy: code=%d err=%q", code, errOut)
	}
}
