//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/convscope/clichat"
)

const help = `Type a message and press Enter. End a line with \ to continue it.
  /allow N        let the agent run what it asked for in request N
  /deny N         refuse request N
  /answer N TEXT  answer question N. Your words count for Baxter too.
  /stop, Ctrl-C   interrupt the agent
  /quit, Ctrl-D   end the session. Baxter stops using this conversation.
Other text that starts with / goes to the agent.`

// crossed separates an answer from a message that the operator may not have read.
const crossed = "(The user had started typing before the agent sent the message above.)"

// request is one that the operator has not answered yet.
type request struct {
	key     string
	ask     *ask
	answers []string
}

type session struct {
	clichat.Session
	dir      string
	journal  *clichat.Journal
	term     *terminal
	driver   driver
	border   boundary
	enrolled time.Time
	wroteAt  time.Time // when the agent last wrote a message
	requests map[int]*request
	numbers  int
}

func converse(ctx context.Context, data string, saved clichat.Session, o options) error {
	s := &session{Session: saved, dir: filepath.Join(data, "sessions", saved.ID), requests: map[int]*request{}}
	p := &process{queue: make(chan []byte, 1024), events: make(chan event, 64), done: make(chan struct{})}
	program := saved.Agent
	switch saved.Agent {
	case clichat.Claude:
		s.driver = &claude{p: p}
	case clichat.Codex:
		s.driver = &codex{p: p}
	case clichat.ACP:
		program = o.Program
		s.driver = &acp{p: p}
	default:
		return errors.New("unknown session agent")
	}
	var err error
	if o.SSH != "" || o.Container != "" {
		s.border, err = newRemote(o, s.ID, program)
	} else {
		s.border, err = newLocal(o, data, s.ID, program)
	}
	if err != nil {
		return err
	}
	if s.journal, err = clichat.OpenJournal(s.dir); err != nil {
		return err
	}
	defer s.journal.Close()
	tty, err := openTTY()
	if err != nil {
		return err
	}
	defer tty.Close()
	if err := s.enroll(ctx); err != nil {
		return err
	}
	logs, err := newCappedLog(filepath.Join(s.dir, "agent.log"))
	if err != nil {
		return err
	}
	defer logs.file.Close()
	cmd := s.border.agent(ctx, s.driver.args(o, strings.TrimPrefix(s.ID, "cli-"), s.Native)...)
	if err := launch(cmd, s.driver, p, logs); err != nil {
		return err
	}
	defer p.stop()
	// A failed ACP resume must never publish the old instructions. The
	// driver's first event confirms that the saved session is open.
	if s.Agent == clichat.ACP {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Minute):
			return errors.New("timed out opening the ACP session")
		case e := <-p.events:
			if e.kind != native {
				return errors.Join(fmt.Errorf("could not open the ACP session (see %s)", logs.file.Name()), e.err)
			}
			if err := s.event(e); err != nil {
				return err
			}
		}
	}
	if s.term, err = newTerminal(tty); err != nil {
		return err
	}
	defer s.term.restore()
	if err := s.journal.Activate(); err != nil {
		return err
	}
	defer s.journal.Close() // before the agent is asked to stop
	s.term.say("%s. Baxter reads what you type here as your instructions. /help lists the commands.", s.ID)

	messages := make(chan message)
	inputEnd := make(chan error, 1)
	go func() {
		for {
			m, err := s.term.readMessage()
			if err != nil {
				inputEnd <- err
				return
			}
			select {
			case messages <- m:
			case <-p.done:
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-inputEnd:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case <-s.term.keys.interrupt:
			s.report(s.driver.interrupt())
		case m := <-messages:
			quit, err := s.input(ctx, m)
			if quit || err != nil {
				return err
			}
		case e := <-p.events:
			if e.kind == ended {
				if e.err == nil {
					s.term.say("the agent has ended")
					return nil
				}
				return fmt.Errorf("the agent has ended: %w\n%s", e.err, logs.tail())
			}
			if err := s.event(e); err != nil {
				return err
			}
		}
	}
}

func (s *session) report(err error) {
	if err != nil {
		s.term.say("%v", err)
	}
}

// enroll claims this conversation for the identity of the agent, or renews its
// certificate. The agent has no bootstrap token to do either.
func (s *session) enroll(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := s.border.enroll(ctx, s.ID)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("bx init for the agent: %w\n%s", err, out)
	}
	s.enrolled = time.Now()
	return nil
}

func (s *session) input(ctx context.Context, m message) (quit bool, err error) {
	word, rest, _ := strings.Cut(m.Text, " ")
	switch word {
	case "":
		return false, nil
	case "/help":
		s.term.say("%s", help)
		return false, nil
	case "/quit":
		return true, nil
	case "/stop":
		s.report(s.driver.interrupt())
		return false, nil
	case "/allow", "/deny", "/answer":
		return false, s.settle(word, strings.TrimSpace(rest), m.Pasted)
	}
	turns := []convscope.Turn{{Author: convscope.Parent, Text: m.Text, Pasted: m.Pasted}}
	if m.started.Before(s.wroteAt) {
		// Baxter reads a short answer with the message right before it. This
		// one arrived while the operator was typing the answer to another.
		turns = append([]convscope.Turn{{Author: convscope.Child, Text: crossed}}, turns...)
	}
	// First the record, then the agent. Otherwise it could act on an earlier
	// permission after the message that withdraws it.
	if err := s.journal.Append(turns...); err != nil {
		return false, err
	}
	if time.Since(s.enrolled) > 30*time.Minute {
		s.report(s.enroll(ctx))
	}
	s.report(s.driver.send(m.full(s.term.keys.all())))
	return false, nil
}

// settle answers a request. It needs its number, so that text typed before the
// request appeared cannot answer it. Letting a tool run is a decision about the
// program's own sandbox, and gives Baxter nothing.
func (s *session) settle(word, rest, pasted string) error {
	number, text, _ := strings.Cut(rest, " ")
	n, err := strconv.Atoi(number)
	r := s.requests[n]
	if err != nil || r == nil {
		s.term.say("there is no open request %q", number)
		return nil
	}
	ask := r.ask
	switch text = strings.TrimSpace(text); {
	case word == "/deny":
		delete(s.requests, n)
		s.report(ask.deny())
		return nil
	case (word == "/answer") != (len(ask.questions) > 0) || word == "/answer" && text == "":
		s.term.say("use /answer %d TEXT for a question, and /allow %d for a tool", n, n)
		return nil
	case word == "/allow":
		delete(s.requests, n)
		s.report(ask.allow(nil))
		return nil
	}
	q := ask.questions[len(r.answers)]
	// The question goes in front, so that a "yes" has what it is about.
	if err := s.journal.Append(convscope.Turn{Author: convscope.Child, Text: clean(q.render())},
		convscope.Turn{Author: convscope.Parent, Text: text, Pasted: pasted}); err != nil {
		return err
	}
	answer := expand(text, s.term.keys.all())
	if i, err := strconv.Atoi(text); err == nil && i > 0 && i <= len(q.options) {
		answer = q.options[i-1]
	}
	if r.answers = append(r.answers, answer); len(r.answers) < len(ask.questions) {
		s.term.say("question %d continues", n)
		s.term.agent("? ", ask.questions[len(r.answers)].render())
		return nil
	}
	delete(s.requests, n)
	s.report(ask.allow(r.answers))
	return nil
}

func (q question) render() string {
	out := q.text
	for i, o := range q.options {
		out += fmt.Sprintf("\n%d. %s", i+1, o)
	}
	return out
}

func (s *session) event(e event) error {
	switch e.kind {
	case wrote:
		text := strings.TrimSpace(clean(e.text))
		if text == "" {
			return nil
		}
		if err := s.journal.Append(convscope.Turn{Author: convscope.Child, Text: text}); err != nil {
			return err
		}
		s.term.agent("│ ", text)
		s.wroteAt = time.Now()
	case noted:
		s.term.agent("· ", brief(e.text, 300))
	case idle:
		s.term.say("ready")
	case native:
		if e.text != s.Native {
			s.Native = e.text
			return s.Save(s.dir)
		}
	case settled:
		for n, r := range s.requests {
			if r.key == e.key {
				delete(s.requests, n)
				s.term.say("request %d is no longer open", n)
			}
		}
	case asked:
		s.numbers++
		n := s.numbers
		s.requests[n] = &request{key: e.key, ask: e.ask}
		if len(e.ask.questions) > 0 {
			s.term.say("question %d. Answer with /answer %d TEXT", n, n)
			s.term.agent("? ", e.ask.questions[0].render())
			return nil
		}
		// All of it: a cut could hide what the operator allows.
		s.term.say("request %d. Use /allow %d or /deny %d", n, n, n)
		s.term.agent("? ", e.ask.what)
	}
	return nil
}

// cappedLog keeps the errors of the program, up to a size.
type cappedLog struct {
	file *os.File
	mu   sync.Mutex
	left int
	last []byte
}

func newCappedLog(path string) (*cappedLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	return &cappedLog{file: f, left: 4 << 20}, err
}

func (l *cappedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := min(len(p), l.left); n > 0 {
		_, _ = l.file.Write(p[:n])
		l.left -= n
	}
	l.last = append(l.last, p...)
	l.last = slices.Clone(l.last[max(0, len(l.last)-1000):])
	return len(p), nil
}

func (l *cappedLog) tail() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.TrimSpace(l.last)
}
