//go:build e2e

package e2e_test

import (
	"context"
	"database/sql"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/convscope/t3chat"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/secret"
	_ "modernc.org/sqlite"
)

// TestIntegrationRealT3 verifies the CLI and external MCP wire format with a
// real server. Both processes run under a fresh HOME without the user's T3
// environment. The test only seeds synthetic data in that empty directory.
func TestIntegrationRealT3(t *testing.T) {
	bin := os.Getenv("BAXTER_TEST_T3")
	if bin == "" {
		t.Skip("set BAXTER_TEST_T3 to the absolute path of a T3 executable")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("BAXTER_TEST_T3 must be absolute")
	}
	home := t.TempDir()
	base := filepath.Join(home, ".t3")
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	command := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, bin, append(args, "--base-dir", base)...)
		cmd.Dir = home
		cmd.Env = []string{"HOME=" + home, "T3CODE_HOME=" + base, "TMPDIR=" + home,
			"PATH=/usr/bin:/bin", "DO_NOT_TRACK=1", "NO_COLOR=1"}
		return cmd
	}
	// The CLI runs migrations and gives this test a short-lived, read-only
	// bearer. Never put it in argv, the environment or test output.
	output, err := command("auth", "session", "issue", "--subject", "mcp-client", "--scope", "orchestration:read", "--ttl", "5m", "--token-only").Output()
	if err != nil {
		t.Fatal("issue test T3 session", err)
	}
	token := secret.New(strings.TrimSpace(string(output)))
	seedT3(t, home)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_, port, err := net.SplitHostPort(addr)
	listener.Close()
	if err != nil {
		t.Fatal(err)
	}
	server := command("serve", "--no-browser", "--host", "127.0.0.1", "--port", port)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = server.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	source := t3chat.MCPSource{Endpoint: "http://" + addr + "/mcp", Token: token, ThreadID: "parent"}
	// T3 can open its socket before the MCP handler is ready.
	var turns []convscope.Turn
	for {
		turns, err = source.Turns(ctx)
		if err == nil {
			break
		}
		select {
		case <-done:
			t.Fatal("T3 exited during startup", server.ProcessState)
		case <-ctx.Done():
			t.Fatal("T3 did not return a complete thread", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
	var authors []convscope.Author
	for _, turn := range turns {
		authors = append(authors, turn.Author)
	}
	if !slices.Equal(authors, []convscope.Author{convscope.Parent, convscope.Parent, convscope.Other}) ||
		turns[0].Text != "Read my project." || turns[1].Text != "Only read." {
		t.Fatalf("unexpected web, mobile and relay attribution: %v", authors)
	}
	source.ThreadID = "command%3Achild"
	child, err := source.Turns(ctx)
	if err != nil || len(child) != 1 || child[0].Author != convscope.Other {
		t.Fatal("a delegated task must not count as a user instruction", err)
	}
	launch := launchT3Thread(t, home, bin)
	first, parent, fork := launch(source.ThreadID), launch("parent"), launch("fork")
	if first[gwclient.EnvT3RootThreadID] != "parent" || first[gwclient.EnvDir] != parent[gwclient.EnvDir] ||
		fork[gwclient.EnvT3RootThreadID] != "fork" || first[gwclient.EnvDir] == fork[gwclient.EnvDir] {
		t.Fatal("incorrect CLI delegation metadata")
	}
}

func seedT3(t *testing.T, home string) {
	t.Helper()
	data, err := os.ReadFile("testdata/t3.sql")
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(home, ".t3", "userdata", "statev2.sqlite")+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow("SELECT count(*) FROM orchestration_v2_projection_threads").Scan(&count); err != nil || count != 0 {
		t.Fatal("expected an empty T3 fixture", err)
	}
	if _, err := db.Exec(`INSERT INTO projection_projects (project_id,title,workspace_root,scripts_json,created_at,updated_at)
		VALUES ('project','Fixture',?,'[]',strftime('%Y-%m-%dT%H:%M:%fZ','now'),strftime('%Y-%m-%dT%H:%M:%fZ','now'))`, home); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(data)); err != nil {
		t.Fatal(err)
	}
}
