package auditlog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func collectLogs(t *testing.T, log *Logger, span time.Duration, agent string) (WindowSnapshot, error) {
	t.Helper()
	read, err := log.ReadLogs(t.Context(), span, agent)
	if err != nil {
		return WindowSnapshot{}, err
	}
	defer read.Close()
	out := WindowSnapshot{Truncated: read.Truncated}
	err = read.Each(t.Context(), func(line []byte) error {
		out.Lines = append(out.Lines, bytes.Clone(line))
		return nil
	})
	return out, err
}

func persistedWindow(t *testing.T, log *Logger) WindowSnapshot {
	t.Helper()
	got, err := collectLogs(t, log, WindowSpan, "")
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRecentLogRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, recentName)

	clock := &testClock{now: time.Now()}
	first := New(io.Discard, 0, WithClock(clock.Now), WithLevel(slog.LevelDebug))
	if err := first.PersistWindow(dir, "test", "ns"); err != nil {
		t.Fatal(err)
	}
	first.Info("old")
	clock.Advance(2 * time.Hour)
	first.Info("before", "agent_id", "bright-fern", "intent_text", "private draft")
	first.Slog().Debug("private model call", "agent_id", "bright-fern")
	first.Warn("unverified client", Unauthenticated())
	first.LogTLSHandshakeError("agent", io.EOF)
	first.CloseWindow()
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(raw, []byte("bright-fern")) || bytes.Contains(raw, []byte("private model call")) || bytes.Contains(raw, []byte("unverified client")) || bytes.Contains(raw, []byte("tls_handshake_error")) {
		t.Fatalf("expected private JSON Lines on disk, size %d, err %v", len(raw), err)
	}
	for line := range bytes.Lines(raw) {
		if !json.Valid(line) {
			t.Fatal("invalid JSON Lines record")
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("log permissions: %v, %v", info, err)
	}
	// A process may have died partway through its final append.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(`{"time":"partial`)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	clock.Advance(WindowSpan - time.Hour)
	var output bytes.Buffer
	second := New(&output, 0, WithClock(clock.Now))
	second.Info("locked")
	if err := second.PersistWindow(dir, "test", "ns"); err != nil {
		t.Fatal(err)
	}
	second.Info("after")
	got := persistedWindow(t, second)
	second.CloseWindow()
	if len(got.Lines) != 3 || got.Truncated || !bytes.Contains(got.Lines[0], []byte("private draft")) ||
		!bytes.Contains(got.Lines[1], []byte("locked")) || !bytes.Contains(got.Lines[2], []byte("after")) {
		t.Fatalf("unexpected restored log: %q", got.Lines)
	}
	if strings.Contains(output.String(), "private") || len(second.Tail()) != 2 {
		t.Fatal("old records were emitted again")
	}
	third := New(io.Discard, 0, WithClock(clock.Now))
	if err := third.PersistWindow(dir, "test", "ns"); err != nil {
		t.Fatal(err)
	}
	defer third.CloseWindow()
	if windowText(persistedWindow(t, third)) != windowText(got) {
		t.Fatal("a second restart duplicated or lost lines")
	}
	clock.Advance(time.Hour)
	if len(persistedWindow(t, third).Lines) != 2 {
		t.Fatal("restart changed the age of an event")
	}
	if _, err := third.ReadLogs(t.Context(), WindowSpan+time.Second, ""); !errors.Is(err, ErrNotKept) {
		t.Fatalf("default log became an unlimited archive: %v", err)
	}
}

func TestRecentLogRotation(t *testing.T) {
	dir := t.TempDir()
	clock := &testClock{now: time.Now()}
	open := func() *Logger {
		t.Helper()
		l := New(io.Discard, 0, WithClock(clock.Now), WithWindowMaxBytes(512))
		if err := l.PersistWindow(dir, "test", "ns"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.CloseWindow)
		return l
	}
	l := open()
	for i := range 300 {
		l.Info("item", "n", i)
	}
	l.Info("too big", "pad", strings.Repeat("x", 1024))
	got := persistedWindow(t, l)
	if !got.Truncated || !strings.Contains(windowText(got), `"n":299`) || strings.Contains(windowText(got), "too big") {
		t.Fatal("unexpected rolling window")
	}
	l.CloseWindow()
	files, err := filepath.Glob(filepath.Join(dir, "recent*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatal("no retained files", err)
	}
	var size int64
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		size += info.Size()
	}
	if size > int64(l.window.maxBytes) {
		t.Fatalf("log was not bounded: %d bytes", size)
	}
	l = open()
	if next := persistedWindow(t, l); windowText(next) != windowText(got) || !next.Truncated {
		t.Fatalf("restart lost truncation or changed the newest records: %q", next.Lines)
	}
	clock.Advance(2 * time.Hour)
	l.Info("recent")
	if next, err := collectLogs(t, l, time.Hour, ""); err != nil || len(next.Lines) != 1 || next.Truncated || !strings.Contains(windowText(next), "recent") {
		t.Fatal("a short query included old lines or an older truncation")
	}
	clock.Advance(WindowSpan)
	l.Info("new day")
	l.CloseWindow()
	if next := persistedWindow(t, open()); len(next.Lines) != 1 || next.Truncated || !strings.Contains(windowText(next), "new day") {
		t.Fatalf("expired records or truncation survived: %q", next.Lines)
	}
}

func TestRecentLogIsolation(t *testing.T) {
	dir := t.TempDir()

	log := New(io.Discard, 0)
	if err := log.PersistWindow(dir, "alpha", "ns"); err != nil {
		t.Fatal(err)
	}
	log.Info("old gateway")
	log.CloseWindow()
	for _, trial := range []struct {
		instance, ns string
	}{{"beta", "ns"}, {"alpha", "other"}} {
		next := New(io.Discard, 0)
		if err := next.PersistWindow(dir, trial.instance, trial.ns); err == nil || len(next.Window().Lines) != 0 {
			t.Fatal("restored another gateway's history")
		}
	}
	path := filepath.Join(dir, recentName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[4] ^= 1 // damage the header
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	other := New(io.Discard, 0)
	if err := other.PersistWindow(dir, "alpha", "ns"); err == nil || len(other.Window().Lines) != 0 {
		t.Fatal("accepted an invalid header")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + ".new"} {
		for _, link := range []func(string, string) error{os.Symlink, os.Link} {
			if err := link(outside, name); err != nil {
				t.Fatal(err)
			}
			if err := other.PersistWindow(dir, "alpha", "ns"); err == nil {
				t.Fatal("accepted a link in the log path")
			}
			if err := os.Remove(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "unchanged" {
		t.Fatal("modified an unrelated file")
	}
}

func TestRecentLogWriteFailure(t *testing.T) {
	var out bytes.Buffer
	log := New(&out, 0)
	if err := log.PersistWindow(t.TempDir(), "test", "ns"); err != nil {
		t.Fatal(err)
	}
	log.window.recent.file.Close()
	log.Info("first")
	log.Info("second")
	if count := strings.Count(out.String(), "log_file_write_failed"); count != 1 || len(log.Window().Lines) != 3 || !strings.Contains(windowText(log.Window()), "log_file_write_failed") {
		t.Fatalf("a log failure hid new records or flooded stderr: %s", out.String())
	}
}

func TestRecentLogBoundsOnLoad(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int
	}{{"record", 64}, {"file", 8192}} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			log := New(io.Discard, 0, WithWindowMaxBytes(512))
			path := filepath.Join(dir, recentName)
			data := bytes.Repeat([]byte{0xff}, tt.size)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			log.Info("this process")
			if err := log.PersistWindow(dir, "test", "ns"); err == nil {
				t.Fatal("accepted oversized log")
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(data, got) || len(log.Window().Lines) != 1 {
				t.Fatal("opening an invalid file overwrote it or lost this process's log")
			}
		})
	}
}
func TestLogSnapshotAcrossRotation(t *testing.T) {
	dir := t.TempDir()
	clock := &testClock{now: time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)}
	l := New(io.Discard, 0, WithClock(clock.Now))
	if err := l.PersistWindow(dir, "test", "ns"); err != nil {
		t.Fatal(err)
	}
	defer l.CloseWindow()
	l.Info("before", "agent_id", "bright-fern")
	l.Info("hidden", "agent_id", "other")
	clock.Advance(2 * time.Minute)
	l.Info("after", "agent_id", "bright-fern")
	snapshot, err := l.ReadLogs(t.Context(), WindowSpan, "bright-fern")
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if len(snapshot.files) != 2 || snapshot.Truncated {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	l.Info("later", "agent_id", "bright-fern")
	clock.Advance(WindowSpan + time.Hour)
	l.Info("new", "agent_id", "bright-fern")
	if got := persistedWindow(t, l); len(got.Lines) != 1 || got.Truncated {
		t.Fatalf("unexpected retained window: %q", got.Lines)
	}
	var got bytes.Buffer
	if err := snapshot.Each(t.Context(), func(line []byte) error { _, err := got.Write(line); return err }); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(got.Bytes(), []byte("\n")) != 2 || !strings.Contains(got.String(), "before") || !strings.Contains(got.String(), "after") || strings.Contains(got.String(), "hidden") || strings.Contains(got.String(), "later") {
		t.Fatalf("snapshot contents changed: %q", got.String())
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := 0
	err = snapshot.Each(ctx, func([]byte) error { n++; cancel(); return nil })
	if n != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled after %d lines: %v", n, err)
	}
}

func TestLogReadDetectsFileShortenedAtNewline(t *testing.T) {
	l := New(io.Discard, 0)
	if err := l.PersistWindow(t.TempDir(), "test", "test"); err != nil {
		t.Fatal(err)
	}
	defer l.CloseWindow()
	l.Info("first")
	first := l.window.recent.size
	l.Info("second")
	read, err := l.ReadLogs(t.Context(), WindowSpan, "")
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	if err := l.window.recent.file.Truncate(first); err != nil {
		t.Fatal(err)
	}
	lines := 0
	err = read.Each(t.Context(), func([]byte) error { lines++; return nil })
	if lines != 1 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read shortened at record boundary: %d lines, %v", lines, err)
	}
}

func TestPolicyTraceIsLocal(t *testing.T) {
	root := t.TempDir()
	dir, err := OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.main.f.Close()
	const agent = "bright-fern"
	var stderr bytes.Buffer
	archive := New(&stderr, 0, WithLevel(slog.LevelDebug), WithDir(dir))
	if archive.PolicyTrace(agent, "abc") != nil || New(io.Discard, 0, WithPolicyTrace(agent)).PolicyTrace(agent, "abc") != nil {
		t.Fatal("input capture requires an explicit agent and archive")
	}
	log := New(&stderr, 0, WithDir(dir), WithLevel(slog.LevelDebug), WithPolicyTrace(agent))
	if log.PolicyTrace("second-agent", "abc") != nil {
		t.Fatal("traced a different agent")
	}
	log.Info("ordinary", "agent_id", agent)
	capture := log.PolicyTrace(agent, "abc")
	if capture == nil {
		t.Fatal("missing diagnostic sink")
	}
	capture(json.RawMessage(`{"input":"private-sample"}`), "observed answer")
	if dir.trace.f == nil {
		t.Fatal("missing trace file")
	}
	defer dir.trace.f.Close()
	info, err := dir.trace.f.Stat()
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("expected a private diagnostic file", err)
	}
	raw, err := os.ReadFile(dir.trace.f.Name())
	if err != nil || !json.Valid(raw) || !bytes.Contains(raw, []byte("private-sample")) || !bytes.Contains(raw, []byte(`"decision_id":"abc"`)) {
		t.Fatal("missing policy input", err)
	}
	for _, scope := range []string{"", agent} {
		s, err := collectLogs(t, log, time.Hour, scope)
		if err != nil || len(s.Lines) != 1 || strings.Contains(windowText(s), "private-sample") || strings.Contains(stderr.String(), "private-sample") {
			t.Fatal("private trace reached the audit log", err)
		}
	}
}
