//go:build linux

package main

import (
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestPastedTextIsNotTyped(t *testing.T) {
	const in = "fix \x1b[200~line 1\r/allow 1\r\x03\x1b[31m\x1b[201~ please\x03\r\x1b[A"
	for name, src := range map[string]io.Reader{
		"at once":      strings.NewReader(in),
		"byte by byte": iotest.OneByteReader(strings.NewReader(in)),
	} {
		k := &keyReader{src: src, interrupt: make(chan struct{}, 1)}
		keys, err := io.ReadAll(k)
		if err != nil || string(keys) != "fix [paste 1] please\r\x1b[A" {
			t.Errorf("%s: %q, %v", name, keys, err)
		}
		if got := k.all(); !slices.Equal(got, []string{"line 1\n/allow 1\n\x03\x1b[31m"}) {
			t.Errorf("%s: pasted %q", name, got)
		}
		if len(k.interrupt) != 1 {
			t.Errorf("%s: Ctrl-C did not interrupt", name)
		}
		m := message{Text: "fix [paste 1] please", Pasted: quoted("fix [paste 1] please", k.all())}
		if m.Pasted != "[paste 1]\nline 1\n/allow 1\n" || m.full(k.all()) != "fix line 1\n/allow 1\n\x03\x1b[31m please" {
			t.Errorf("%s: %+v", name, m)
		}
		if quoted("fix", k.all()) != "" {
			t.Error("a removed paste is still there")
		}
	}
}

func TestAgentCannotWriteToTheTerminal(t *testing.T) {
	// The answers to these would arrive as keys.
	for _, s := range []string{"\x1b[6n", "\x1bP$q q\x1b\\", "\x1b]0;x\x07", "\u009b6n", "\x05", "\x1b[?2004l", "a\rb", "\u202e", "\u200b"} {
		if got := clean("x" + s + "y"); strings.ContainsFunc(got, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("%q became %q", s, got)
		}
	}
	if got := clean("ok\n\tdone\xff"); got != "ok\n done\uFFFD" {
		t.Errorf("%q", got)
	}
}

func TestWrapKeepsTheMarkInFront(t *testing.T) {
	long := strings.Repeat("a", 25) + "\nbx-session: request 1"
	if got := wrap(long, 10); !slices.Equal(got, []string{"aaaaaaaaaa", "aaaaaaaaaa", "aaaaa", "bx-session", ": request ", "1"}) {
		t.Errorf("%q", got)
	}
	if got := wrap("漢字漢字漢字", 10); len(got) != 2 {
		t.Errorf("wide text: %q", got)
	}
	if got := wrap("", 10); len(got) != 1 {
		t.Errorf("%q", got)
	}
}
