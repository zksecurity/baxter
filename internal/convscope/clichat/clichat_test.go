package clichat

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/testfixture/sockettest"
)

func newSession(t *testing.T, sessions, agent string) (Session, string) {
	t.Helper()
	s := Session{ID: "cli-" + NewUUID(), Agent: agent}
	dir := filepath.Join(sessions, s.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func open(t *testing.T, dir string) *Journal {
	t.Helper()
	j, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.Close)
	if err := j.Activate(); err != nil {
		t.Fatal(err)
	}
	return j
}

func said(text string) convscope.Turn { return convscope.Turn{Author: convscope.Parent, Text: text} }

func listen(t *testing.T, h http.Handler) string {
	t.Helper()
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
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return socket
}

func TestOnlyOpenConversationsAreServed(t *testing.T) {
	sessions := t.TempDir()
	socket := listen(t, Bridge(sessions))
	a, dirA := newSession(t, sessions, Claude)
	b, dirB := newSession(t, sessions, Codex)
	c, dirC := newSession(t, sessions, ACP)
	turns := func(id string) ([]convscope.Turn, string, error) {
		s := &Source{Socket: socket, ID: id}
		got, err := s.Turns(t.Context())
		return got, s.Origin(), err
	}
	if _, _, err := turns(a.ID); err == nil {
		t.Fatal("served a conversation that nobody has open")
	}
	ja := open(t, dirA)
	if got, _, err := turns(a.ID); err != nil || len(got) != 0 {
		t.Fatalf("new conversation: %v, %v", got, err)
	}
	if err := ja.Append(convscope.Turn{Author: convscope.Child, Text: "Push?"}, convscope.Turn{Author: convscope.Parent, Text: "yes [paste 1]", Pasted: "[paste 1]\nlog"}); err != nil {
		t.Fatal(err)
	}
	jb := open(t, dirB)
	if err := jb.Append(said("only read")); err != nil {
		t.Fatal(err)
	}
	got, origin, err := turns(a.ID)
	if err != nil || len(got) != 2 || got[0].Author != convscope.Child || got[1].Text != "yes [paste 1]" || got[1].Pasted == "" || origin != "Claude Code via bx-session" {
		t.Fatalf("%q %+v %v", origin, got, err)
	}
	if got, origin, err = turns(b.ID); err != nil || len(got) != 1 || got[0].Text != "only read" || origin != "Codex via bx-session" {
		t.Fatalf("mixed two sessions: %q %+v %v", origin, got, err)
	}
	if err := open(t, dirC).Append(said("from the terminal")); err != nil {
		t.Fatal(err)
	}
	if got, origin, err = turns(c.ID); err != nil || len(got) != 1 || got[0].Text != "from the terminal" || origin != "ACP via bx-session" {
		t.Fatalf("ACP session: %q %+v %v", origin, got, err)
	}
	if _, err := OpenJournal(dirA); err == nil {
		t.Fatal("two launchers for one session")
	}
	ja.Close()
	if _, _, err := turns(a.ID); err == nil {
		t.Fatal("served a conversation after its launcher ended")
	}
	if ja.Append(said("later")) == nil {
		t.Fatal("wrote to a closed journal")
	}
	// A launcher may reserve a session and then fail to open the terminal
	// or enroll. A previous grant must remain unusable while that happens.
	pending, err := OpenJournal(dirA)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	if _, _, err := turns(a.ID); err == nil {
		t.Fatal("reserving a session briefly revived the old conversation")
	}
	pending.Close()
	ja = open(t, dirA)
	if err := ja.Append(said("stop")); err != nil {
		t.Fatal(err)
	}
	if got, _, err = turns(a.ID); err != nil || len(got) != 3 || got[2].Text != "stop" || got[2].At.Before(got[1].At) {
		t.Fatalf("resumed: %+v %v", got, err)
	}
	for _, id := range []string{"", "cli-", "../" + a.ID, a.ID + "/..", strings.ToUpper(a.ID), "cli-" + NewUUID()} {
		if _, _, err := turns(id); err == nil {
			t.Errorf("served %q", id)
		}
	}
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := (&Source{Socket: socket, ID: a.ID}).Turns(cancelled); err == nil {
		t.Error("ignored cancellation")
	}
}

func TestOversizedJournalIsNeverTruncatedToOldInstructions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, journalName)
	j := open(t, dir)
	if err := j.Append(said("publish")); err != nil {
		t.Fatal(err)
	}
	j.Close()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(strings.Repeat("x", maxBytes) + "\n")
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatalf("write journal: %v, %v", err, closeErr)
	}
	if j, err := OpenJournal(dir); err == nil {
		j.Close()
		t.Error("reopened an oversized journal")
	}
	if info, err := os.Stat(path); err != nil || info.Size() <= maxBytes {
		t.Errorf("truncated an oversized journal: %v", err)
	}
}

func TestDamagedJournal(t *testing.T) {
	sessions := t.TempDir()
	socket := listen(t, Bridge(sessions))
	s, dir := newSession(t, sessions, Claude)
	j := open(t, dir)
	if err := j.Append(said("one"), said("do not push")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, journalName)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(good), "\n")
	for name, data := range map[string]string{
		"lost message":   lines[1],
		"repeated":       lines[0] + lines[0],
		"unfinished":     string(good) + `{"seq":2,"author":"us`,
		"unknown author": strings.Replace(string(good), `"author":"user"`, `"author":"other"`, 1),
		"no time":        `{"seq":0,"author":"user","text":"push"}` + "\n",
		"two authors":    strings.Replace(string(good), `"author":"user"`, `"author":"agent","author":"user"`, 1),
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := (&Source{Socket: socket, ID: s.ID}).Turns(t.Context()); err == nil {
			t.Errorf("%s: served %+v", name, got)
		}
	}
	j.Close()
	// A crash in a write leaves part of a line, which the agent never got.
	if err := os.WriteFile(path, append(good, `{"seq":2,"auth`...), 0o600); err != nil {
		t.Fatal(err)
	}
	j = open(t, dir)
	if err := j.Append(said("three")); err != nil {
		t.Fatal(err)
	}
	if got, err := (&Source{Socket: socket, ID: s.ID}).Turns(t.Context()); err != nil || len(got) != 3 || got[2].Text != "three" {
		t.Fatalf("after a crash: %+v, %v", got, err)
	}
	// The message that does not fit may be the one that says stop.
	if err := j.Append(said(strings.Repeat("x", maxBytes))); err == nil {
		t.Fatal("no limit")
	}
	if _, err := (&Source{Socket: socket, ID: s.ID}).Turns(t.Context()); err == nil {
		t.Fatal("still open after a message was lost")
	}
}

func TestSourceChecksTheReply(t *testing.T) {
	id := "cli-" + NewUUID()
	valid := `{"id":"` + id + `","agent":"claude","turns":[{"author":"user","text":"read","at":"2026-01-02T03:04:05Z"}]}`
	for name, body := range map[string]string{
		"":              valid,
		"other session": strings.Replace(valid, id, "cli-"+NewUUID(), 1),
		"other agent":   strings.Replace(valid, "claude", "t3", 1),
		"no turns":      `{"id":"` + id + `","agent":"claude"}`,
		"no time":       strings.Replace(valid, `,"at":"2026-01-02T03:04:05Z"`, "", 1),
		"partial":       valid[:len(valid)-1],
		"redirect":      "redirect",
	} {
		socket := listen(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if body == "redirect" {
				http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
				return
			}
			_, _ = io.WriteString(w, body)
		}))
		if _, err := (&Source{Socket: socket, ID: id}).Turns(t.Context()); (err == nil) != (name == "") {
			t.Errorf("%q: %v", name, err)
		}
	}
}
