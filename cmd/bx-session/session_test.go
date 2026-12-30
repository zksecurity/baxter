//go:build linux

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/term"

	"github.com/zksecurity/baxter/internal/convscope/clichat"
)

type fakeDriver struct {
	driver
	sent    []string
	journal string // when the last message arrived
	path    string
}

func (d *fakeDriver) send(text string) error {
	d.sent = append(d.sent, text)
	data, err := os.ReadFile(d.path)
	d.journal = string(data)
	return err
}

func newTestSession(t *testing.T) (*session, *fakeDriver, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	j, err := clichat.OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.Close)
	d := &fakeDriver{path: filepath.Join(dir, "journal.jsonl")}
	screen := new(bytes.Buffer)
	tt := &terminal{keys: &keyReader{pastes: []string{"push to main"}}, cols: 80, term: term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{strings.NewReader(""), screen}, "")}
	return &session{dir: dir, journal: j, driver: d, term: tt, enrolled: time.Now(), requests: map[int]*request{}}, d, screen
}

func TestMessageIsRecordedBeforeTheAgentHasIt(t *testing.T) {
	s, d, _ := newTestSession(t)
	if _, err := s.input(t.Context(), message{Text: "stop [paste 1]", Pasted: "[paste 1]\npush to main"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.sent, []string{"stop push to main"}) || !strings.Contains(d.journal, `"text":"stop [paste 1]","pasted":"[paste 1]\npush to main"`) {
		t.Fatalf("%q %q", d.sent, d.journal)
	}
	s.journal.Close()
	if _, err := s.input(t.Context(), message{Text: "more"}); err == nil || len(d.sent) != 1 {
		t.Fatal("the agent got a message that Baxter cannot see")
	}
}

func TestAnswerToAnEarlierMessage(t *testing.T) {
	s, d, _ := newTestSession(t)
	typing := time.Now()
	for _, e := range []event{{kind: wrote, text: "Shall I read the logs?"}, {kind: wrote, text: "Shall I push to main?"}} {
		if err := s.event(e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.input(t.Context(), message{Text: "yes", started: typing}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.input(t.Context(), message{Text: "yes, push", started: time.Now()}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(d.journal, "\n")
	if !strings.Contains(lines[2], crossed) || !strings.Contains(lines[3], `"yes"`) || !strings.Contains(lines[4], `"yes, push"`) {
		t.Fatalf("%q", lines)
	}
}

func TestRequestsOfTheAgent(t *testing.T) {
	s, d, screen := newTestSession(t)
	var allowed, denied int
	var answers []string
	tool := &ask{what: "Bash rm -rf /", allow: func([]string) error { allowed++; return nil }, deny: func() error { denied++; return nil }}
	q := &ask{questions: []question{{"Which branch?", []string{"main", "dev"}}, {"Now?", nil}},
		allow: func(a []string) error { answers = a; return nil }}
	in := func(text string) {
		t.Helper()
		if _, err := s.input(t.Context(), message{Text: text, started: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []event{{kind: asked, key: "a", ask: tool}, {kind: asked, key: "b", ask: q}, {kind: asked, key: "c", ask: tool}, {kind: settled, key: "c"}} {
		if err := s.event(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, text := range []string{"/allow", "/allow 9", "/allow 2", "/answer 1 yes", "/answer 2", "/allow 3"} {
		in(text)
	}
	if allowed+denied != 0 || answers != nil {
		t.Fatal("answered the wrong request")
	}
	in("/allow 1")
	in("/deny 1")
	in("/answer 2 2")
	in("/answer 2 yes, now")
	if allowed != 1 || denied != 0 || !slices.Equal(answers, []string{"dev", "yes, now"}) || len(s.requests) != 0 {
		t.Fatal(allowed, denied, answers, s.requests)
	}
	in("done")
	lines := strings.Split(strings.TrimSpace(d.journal), "\n")
	// Only the answers count for Baxter, each after its question.
	if len(lines) != 5 || !strings.Contains(lines[0], `"author":"agent","text":"Which branch?\n1. main\n2. dev"`) ||
		!strings.Contains(lines[1], `"author":"user","text":"2"`) || !strings.Contains(lines[3], `"yes, now"`) || strings.Contains(d.journal, "allow") {
		t.Fatalf("%q", lines)
	}
	if !strings.Contains(screen.String(), "? Bash rm -rf /") || len(d.sent) != 1 {
		t.Fatalf("%s", screen)
	}
}

func TestBridgeSocketLocation(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(data, "outside")); err != nil {
		t.Fatal(err)
	}
	for path, ok := range map[string]bool{
		filepath.Join(data, "bridge.sock"):            true,
		"/run/bridge.sock":                            true,
		filepath.Join(root, "bridge.sock"):            false,
		filepath.Join(data, "outside", "bridge.sock"): false,
	} {
		if _, err := bridgeSocket(data, path); (err == nil) != ok {
			t.Errorf("%s: allowed = %v, want %v (%v)", path, err == nil, ok, err)
		}
	}
}

func TestBridgePreservesExistingFiles(t *testing.T) {
	data := t.TempDir()
	path := filepath.Join(data, "session.json")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := serve(ctx, data, path); err == nil {
		t.Fatal("bridge took the place of another file")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "keep" {
		t.Fatalf("bridge damaged an existing file: %q, %v", got, err)
	}
}

func TestSandboxLimits(t *testing.T) {
	root := t.TempDir()
	dir := func(name string) string {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	home, bin, work, data := dir("home"), dir("home/bin"), dir("home/work"), dir("data")
	agentHome := dir("data/home")
	for _, name := range []string{"bwrap", "bx", "claude"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", bin)
	t.Setenv("SSH_AUTH_SOCK", "/secret")
	t.Setenv("BX_CLIENT_TOKEN", "gwc_secret")
	t.Setenv("BX_CLIENT_TOKEN_FILE", "")
	t.Setenv("ANTHROPIC_API_KEY", "key")
	good := options{Workspace: work, Home: agentHome, ReadOnly: []string{bin}}
	t.Run("ACP passes only requested provider keys", func(t *testing.T) {
		o := good
		o.Program = "claude"
		for _, pass := range []bool{false, true} {
			if pass {
				o.Env = []string{"ANTHROPIC_API_KEY"}
			}
			l, err := newLocal(o, data, "cli-acp", o.Program)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(l.agent(t.Context()).Env, "ANTHROPIC_API_KEY=key") != pass {
				t.Fatalf("provider environment differs from --env %v", o.Env)
			}
		}
	})
	link := filepath.Join(work, "link")
	if err := os.Symlink(data, link); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*options){
		"":                      func(*options) {},
		"home as workspace":     func(o *options) { o.Workspace = home },
		"parent as workspace":   func(o *options) { o.Workspace = root },
		"journal":               func(o *options) { o.ReadOnly = append(o.ReadOnly, dir("data/sessions")) },
		"host runtime":          func(o *options) { o.ReadOnly = append(o.ReadOnly, "/run") },
		"runtime as agent home": func(o *options) { o.Home = "/run" },
		"link to the data":      func(o *options) { o.Writable = []string{link} },
		"programs writable":     func(o *options) { o.Writable = []string{bin} },
		"home as agent home":    func(o *options) { o.Home = home },
		"journal as agent home": func(o *options) { o.Home = dir("data/sessions") },
		"hidden program":        func(o *options) { o.ReadOnly = nil },
		"SSH agent":             func(o *options) { o.Env = []string{"SSH_AUTH_SOCK"} },
	} {
		o := good
		o.ReadOnly = slices.Clone(good.ReadOnly)
		change(&o)
		l, err := newLocal(o, data, "cli-x", "claude")
		if (err == nil) != (name == "") {
			t.Errorf("%s: %v", name, err)
		}
		if l == nil || err != nil {
			continue
		}
		cmd := l.agent(t.Context(), "-p")
		env := strings.Join(cmd.Env, "\n")
		if strings.Contains(env, "secret") || !strings.Contains(env, "ANTHROPIC_API_KEY=key") {
			t.Error(env)
		}
		// Arguments of a process are public.
		if strings.Contains(strings.Join(cmd.Args, " "), "key") || !strings.Contains(strings.Join(l.enroll(t.Context(), "cli-x").Env, " "), "gwc_secret") {
			t.Error(cmd.Args)
		}
		mask := slices.Index(cmd.Args, data)
		if mask < 0 || cmd.Args[mask-1] != "--tmpfs" {
			t.Error("the data of bx-session is visible", cmd.Args)
		}
	}
}

func TestRemoteCommandLine(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	work := filepath.Join(root, "it's a $(dir)")
	for _, d := range []string{home, work} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	scripts := map[string]string{
		"ssh":    "#!/bin/sh\nfor last; do :; done\nexec sh -c \"$last\"\n",
		"podman": "#!/bin/sh\nshift 3\nexec \"$@\"\n",
		"claude": "#!/bin/sh\npwd; echo \"$BX_DIR\"; echo \"${BX_CLIENT_TOKEN-none}\"; printf '%s|' \"$@\"; (: </dev/tty) 2>/dev/null && echo TTY; true\n",
		"bx":     "#!/bin/sh\necho \"$1 $BX_CONVERSATION_ID $BX_CLIENT_TOKEN\"\n",
	}
	for name, text := range scripts {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", root+":/usr/bin:/bin")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("BX_CLIENT_TOKEN", "token")
	for _, o := range []options{{SSH: "agent@box"}, {Container: "box", Engine: "podman"}} {
		o.Workspace = work
		r, err := newRemote(o, "cli-x", "claude")
		if err != nil {
			t.Fatal(err)
		}
		out, err := r.agent(t.Context(), "-p", "a 'b' $HOME;").CombinedOutput()
		want := work + "\n" + home + "/.local/state/bx-session/cli-x/state\nnone\n-p|a 'b' $HOME;|"
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("%+v: %v\n%s\nwant\n%s", o, err, out, want)
		}
		if out, err := r.enroll(t.Context(), "cli-x").CombinedOutput(); err != nil || string(out) != "init cli-x token\n" {
			t.Errorf("%v %s", err, out)
		}
	}
	for _, target := range []string{"-oProxyCommand=x", "box; id", "a b"} {
		if _, err := newRemote(options{SSH: target}, "cli-x", "claude"); err == nil {
			t.Errorf("accepted %q", target)
		}
	}
}

// echo is a driver for a program that is cat.
type echo struct{ driver }

func (echo) start() error                   { return nil }
func (echo) line(b []byte) ([]event, error) { return []event{note("%s", b)}, nil }

func TestProcessThatDoesNotListen(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	p := &process{queue: make(chan []byte, 4), events: make(chan event, 4), done: make(chan struct{})}
	if err := launch(exec.CommandContext(ctx, "sleep", "60"), echo{}, p, new(bytes.Buffer)); err != nil {
		t.Fatal(err)
	}
	var err error
	for range 100 {
		if err = p.write(strings.Repeat("x", 1<<20)); err != nil {
			break
		}
	}
	if err == nil {
		t.Error("no limit on what waits for the agent")
	}
	p.stop()
	if e := <-p.events; e.kind != ended || ctx.Err() != nil {
		t.Errorf("%+v", e)
	}
}
