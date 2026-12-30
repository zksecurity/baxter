//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
	"golang.org/x/text/width"

	"github.com/zksecurity/baxter/internal/termtext"
)

// terminal is the operator's side. It is the only source of the user's words, so
// it reads the controlling terminal and never standard input, which a script can
// fill. What the agent writes is cleaned: a terminal answers some control
// sequences by typing, which would turn the agent's output into user input.
type terminal struct {
	tty     *os.File
	keys    *keyReader
	term    *term.Terminal
	restore func()
	mu      sync.Mutex
	cols    int
}

func openTTY() (*os.File, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("bx-session needs a terminal: only a person at the keyboard can give instructions")
	}
	return tty, nil
}

func newTerminal(tty *os.File) (*terminal, error) {
	state, err := term.MakeRaw(int(tty.Fd()))
	if err != nil {
		tty.Close()
		return nil, err
	}
	// What was typed before the session was not meant for it.
	_ = unix.IoctlSetInt(int(tty.Fd()), unix.TCFLSH, unix.TCIFLUSH)
	t := &terminal{tty: tty, keys: &keyReader{src: tty, interrupt: make(chan struct{}, 1)}}
	t.term = term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{t.keys, tty}, "> ")
	_, _ = tty.WriteString("\x1b[?2004h") // mark pasted text
	resized := make(chan os.Signal, 1)
	signal.Notify(resized, syscall.SIGWINCH)
	resize := func() {
		cols, rows, err := term.GetSize(int(tty.Fd()))
		if err != nil || cols < 20 {
			cols, rows = 80, 24
		}
		t.mu.Lock()
		t.cols = cols
		t.mu.Unlock()
		_ = t.term.SetSize(cols, rows)
	}
	resize()
	go func() {
		for range resized {
			resize()
		}
	}()
	t.restore = sync.OnceFunc(func() {
		signal.Stop(resized)
		_, _ = tty.WriteString("\x1b[?2004l\r\n")
		_ = term.Restore(int(tty.Fd()), state)
	})
	return t, nil
}

// message is one input of the operator. Text has "[paste 1]" where Pasted, which
// others may have written, was inserted.
type message struct {
	Text, Pasted string
	started      time.Time // of the first key
}

// full is the message as the agent gets it.
func (m message) full(pastes []string) string { return expand(m.Text, pastes) }

// readMessage waits for a message. A backslash at the end continues the line.
func (t *terminal) readMessage() (message, error) {
	var lines []string
	for {
		line, err := t.term.ReadLine()
		if err != nil {
			return message{}, err
		}
		more, found := strings.CutSuffix(line, `\`)
		lines = append(lines, more)
		if found {
			t.term.SetPrompt("… ")
			continue
		}
		t.term.SetPrompt("> ")
		text := strings.TrimSpace(clean(strings.Join(lines, "\n")))
		return message{Text: text, Pasted: quoted(text, t.keys.all()), started: t.keys.take()}, nil
	}
}

// say prints a line of bx-session itself.
func (t *terminal) say(format string, args ...any) {
	t.print("bx-session: ", "            ", fmt.Sprintf(format, args...))
}

// agent prints text the agent controls. Each line on the screen, also a wrapped
// one, starts with a bar, so it cannot look like one of bx-session or the operator.
func (t *terminal) agent(mark, text string) { t.print(mark, "│ ", text) }

func (t *terminal) print(first, rest, text string) {
	t.mu.Lock()
	cols := t.cols
	t.mu.Unlock()
	var out strings.Builder
	prefix := first
	for _, line := range wrap(clean(text), cols-13) {
		out.WriteString(prefix + line + "\n")
		prefix = rest
	}
	_, _ = t.term.Write([]byte(out.String()))
}

// wrap breaks lines at n columns. It counts too much rather than too little.
func wrap(text string, n int) []string {
	var out []string
	for line := range strings.SplitSeq(strings.TrimRight(text, "\n"), "\n") {
		var b strings.Builder
		used := 0
		for _, r := range line {
			w := 1
			if r > unicode.MaxLatin1 && width.LookupRune(r).Kind() != width.Neutral {
				w = 2
			}
			if used+w > max(n, 2) {
				out = append(out, b.String())
				b.Reset()
				used = 0
			}
			b.WriteRune(r)
			used += w
		}
		out = append(out, b.String())
	}
	return out
}

// clean removes what does not show as itself. The journal keeps the same text, so
// that the policy agent sees what the operator saw.
func clean(s string) string {
	s = termtext.StripTerminalEscapes(strings.ToValidUTF8(s, "\uFFFD"))
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t':
			return ' '
		case unicode.IsControl(r) || termtext.IsFormatOrIgnorable(r):
			return -1
		}
		return r
	}, s)
}

const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
	maxPaste   = 1 << 20
)

// keyReader takes pasted text out of the keys, and puts "[paste 1]" in its place.
// Ctrl-C becomes an interrupt, as the line editor would end the session on it.
type keyReader struct {
	src       io.Reader
	interrupt chan struct{}
	held, out []byte // held: could be the start of a marker, which a slow link can split
	pasting   bool
	paste     []byte

	mu      sync.Mutex
	pastes  []string
	started time.Time
}

// take returns when the keys of a message began.
func (k *keyReader) take() time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()
	at := k.started
	k.started = time.Time{}
	return at
}

func (k *keyReader) all() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.pastes[:len(k.pastes):len(k.pastes)]
}

func (k *keyReader) Read(p []byte) (int, error) {
	for len(k.out) == 0 {
		buf := make([]byte, 4096)
		n, err := k.src.Read(buf)
		k.mu.Lock()
		if k.started.IsZero() {
			k.started = time.Now()
		}
		k.mu.Unlock()
		k.feed(buf[:n])
		if err != nil && len(k.out) == 0 {
			return 0, err
		}
	}
	n := copy(p, k.out)
	k.out = k.out[n:]
	return n, nil
}

func (k *keyReader) feed(in []byte) {
	in = append(k.held, in...)
	k.held = nil
	for len(in) > 0 {
		marker := pasteStart
		if k.pasting {
			marker = pasteEnd
		}
		if bytes.HasPrefix(in, []byte(marker)) {
			in = in[len(marker):]
			if k.pasting {
				k.mu.Lock()
				k.pastes = append(k.pastes, strings.ReplaceAll(strings.ToValidUTF8(string(k.paste), "\uFFFD"), "\r", "\n"))
				k.out = append(k.out, pasteName(len(k.pastes))...)
				k.mu.Unlock()
				k.paste = nil
			}
			k.pasting = !k.pasting
			continue
		}
		if len(in) < len(marker) && strings.HasPrefix(marker, string(in)) {
			k.held = bytes.Clone(in)
			return
		}
		b := in[0]
		in = in[1:]
		switch {
		case k.pasting:
			if len(k.paste) < maxPaste {
				k.paste = append(k.paste, b)
			}
		case b == 3:
			select {
			case k.interrupt <- struct{}{}:
			default:
			}
		default:
			k.out = append(k.out, b)
		}
	}
}

func pasteName(n int) string { return fmt.Sprintf("[paste %d]", n) }

// expand puts pasted text back into a message.
func expand(text string, pastes []string) string {
	var pairs []string
	for i, p := range pastes {
		pairs = append(pairs, pasteName(i+1), p)
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// quoted lists the pasted text that a message has.
func quoted(text string, pastes []string) string {
	var out []string
	for i, p := range pastes {
		if name := pasteName(i + 1); strings.Contains(text, name) {
			out = append(out, name+"\n"+clean(p))
		}
	}
	return strings.Join(out, "\n")
}

// brief shortens a detail such as the input of a tool.
func brief(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
