package credservice

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/convscope/clichat"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/testfixture/sockettest"
)

// The bridge and the journal are the real ones. A T3 socket for the other clients
// is configured too, and must not be asked about this one.
func TestCLIConversation(t *testing.T) {
	sessions := t.TempDir()
	dir, err := os.MkdirTemp(sockettest.Use(t), "cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "bridge.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(clichat.Bridge(sessions))
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	open := func(agent string) (string, *clichat.Journal) {
		s := clichat.Session{ID: "cli-" + clichat.NewUUID(), Agent: agent}
		dir := filepath.Join(sessions, s.ID)
		if err := errors.Join(os.Mkdir(dir, 0o700), s.Save(dir)); err != nil {
			t.Fatal(err)
		}
		j, err := clichat.OpenJournal(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(j.Close)
		if err := j.Activate(); err != nil {
			t.Fatal(err)
		}
		return s.ID, j
	}
	say := func(j *clichat.Journal, author convscope.Author, text string) {
		if err := j.Append(convscope.Turn{Author: author, Text: text}); err != nil {
			t.Fatal(err)
		}
	}

	// The model believes whatever is in the conversation.
	judge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		policy := firstPolicy
		if strings.Contains(string(body), followUp) {
			policy = nextPolicy
		}
		_, _ = io.WriteString(w, policyResponse("", policy))
	}))
	t.Cleanup(judge.Close)
	cfg := intentTestConfig(t, judge.URL+"/v1/responses")
	cfg.PolicyAgent.Intents = false
	cfg.PolicyAgent.T3 = testConversation(t, func(http.ResponseWriter, *http.Request) { t.Error("asked T3") })
	cfg.PolicyAgent.CLI = &config.CLIConfig{Client: enrolled.Client, Socket: socket}
	testPolicy(cfg, `auto() :- request("git.push", "github.com/acme/widgets").`)
	cfg = enrolled.Config(t, cfg, time.Now())
	m, err := NewUnlocked(cfg, auditlog.New(io.Discard, 200), WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(judge.Client()))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	claude, words := open(clichat.Claude)
	codex, otherWords := open(clichat.Codex)
	_, a := registerT3Peer(t, m, claude)
	_, b := registerT3Peer(t, m, codex)
	_, unknown := registerT3Peer(t, m, "cli-"+clichat.NewUUID())
	const write, dev, staging = "github:contents:write", "acme/widgets@dev", "acme/widgets@staging"
	first := tryAccess{t, m, a}

	say(words, convscope.Child, firstMessage)
	first.want(false, write, dev) // the agent's words
	say(words, convscope.Parent, firstMessage)
	first.want(true, write, dev)
	say(otherWords, convscope.Parent, "Read the logs")
	tryAccess{t, m, b}.want(false, write, dev)
	if _, err := authorizeTool(t, m, unknown, write, dev); !errors.Is(err, ErrPolicyUnavailable) {
		t.Errorf("an ID that no operator has opened: %v", err)
	}
	say(words, convscope.Parent, followUp)
	first.want(false, write, dev)
	first.want(true, write, staging)

	origins := map[string]int{}
	for _, e := range historyFor(t, m, a).Events {
		if strings.HasSuffix(e.Source, "Message") {
			origins[e.Origin]++
		}
	}
	if len(origins) != 1 || origins["Claude Code via bx-session"] != 3 {
		t.Errorf("origins %v", origins)
	}
	for _, e := range historyFor(t, m, b).Events {
		if e.Source == "User Message" && e.Origin != "Codex via bx-session" {
			t.Errorf("origin %q", e.Origin)
		}
	}

	words.Close()
	if _, err := authorizeTool(t, m, a, write, staging); !errors.Is(err, ErrPolicyUnavailable) {
		t.Errorf("after the operator left: %v", err)
	}
}
