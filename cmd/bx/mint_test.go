package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/gwclient"
)

func TestMintAndEnrollWithBundle(t *testing.T) {
	cg := startCLIRealGateway(t, time.Now().UTC().Truncate(time.Second), 0)
	env := map[string]string{
		gwclient.EnvOrigin: cg.origin, gwclient.EnvServerCert: cg.pinFile, gwclient.EnvClientToken: cg.token,
		gwclient.EnvDir: filepath.Join(t.TempDir(), "parent"),
	}
	run := func(env map[string]string, stdin string, args ...string) (exitCode, string, string) {
		var out, errOut strings.Builder
		code := runWithOptions(t.Context(), args, cliOptions{
			cwd: t.TempDir(), getenv: func(k string) string { return env[k] },
			stdin: strings.NewReader(stdin), stdout: &out, stderr: &errOut, nowFn: cg.Now,
		})
		return code, out.String(), errOut.String()
	}
	must := func(env map[string]string, stdin string, args ...string) string {
		t.Helper()
		code, out, errOut := run(env, stdin, args...)
		if code != exitOK {
			t.Fatalf("bx %v: %d %s", args, code, errOut)
		}
		return out
	}
	line := func(out, key string) string {
		_, rest, _ := strings.Cut(out, key+": ")
		value, _, _ := strings.Cut(rest, "\n")
		return value
	}
	parent := line(must(env, "", "init"), "name")

	for i, viaFile := range []bool{false, true} {
		cg.mu.Lock()
		cg.now = cg.now.Add(time.Second)
		cg.mu.Unlock()
		bundle := must(env, "", "mint", "--lease", "10m")
		if strings.Count(bundle, "\n") != 1 {
			t.Fatalf("a bundle has to be one line: %d", strings.Count(bundle, "\n"))
		}
		box := map[string]string{gwclient.EnvDir: filepath.Join(t.TempDir(), "box")}
		source := "-"
		if viaFile {
			source = filepath.Join(t.TempDir(), "box.bundle")
			if err := os.WriteFile(source, []byte(bundle), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		name := line(must(box, bundle, "init", "--bundle", source), "name")
		gwclient.UseBundledEndpoint("", func(k string) string { return box[k] }, func(k, v string) error { box[k] = v; return nil })
		status := must(box, "", "status")
		if line(status, "name") != parent || line(status, "sub_identity") != name || name == parent {
			t.Errorf("%d: status of the box:\n%s", i, status)
		}
	}
	for _, args := range [][]string{{"mint", "--lease", "10s"}, {"mint", "--lease", "x"}, {"mint", "y"}, {"hold", "y"}} {
		if code, _, _ := run(env, "", args...); code != exitUsage {
			t.Errorf("bx %v: exit %d, want %d", args, code, exitUsage)
		}
	}
	if code, _, errOut := run(map[string]string{gwclient.EnvDir: filepath.Join(t.TempDir(), "z")}, "secret-text", "init", "--bundle", "-"); code != exitError || strings.Contains(errOut, "secret-text") {
		t.Errorf("a damaged bundle: %d %s", code, errOut)
	}
}
