package auditlog

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newDirLog(t *testing.T, path string, now func() time.Time, opts ...Option) *Logger {
	t.Helper()
	dir, err := OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	return New(io.Discard, 0, append(opts, WithDir(dir), WithClock(now), WithLevel(slog.LevelDebug))...)
}

func readDay(t *testing.T, path, prefix string, day time.Time) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(path, prefix+dayOf(day)+fileSuffix))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDirKeepsEverything(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	now := time.Now()
	clock := func() time.Time { return now }
	var out bytes.Buffer
	dir, err := OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	log := New(&out, 0, WithDir(dir), WithClock(clock), WithLevel(slog.LevelDebug))
	log.Slog().Debug("detail")
	log.Warn("stranger", Unauthenticated())
	log.LogTLSHandshakeError("agent", io.EOF)
	main, other := readDay(t, path, filePrefix, now), readDay(t, path, unauthenticatedFilePrefix, now)
	if !strings.Contains(main, "detail") || strings.Contains(main, "stranger") ||
		!strings.Contains(other, "stranger") || !strings.Contains(other, "tls_handshake_error") {
		t.Errorf("the two files: %q and %q", main, other)
	}
	if len(main)+len(other) != out.Len() {
		t.Error("the files are not what Baxter wrote to its output")
	}
	// A new day gets a new file, and the old one stays.
	yesterday := now
	now = now.Add(24 * time.Hour)
	log.Info("next")
	if !strings.Contains(readDay(t, path, filePrefix, now), "next") || readDay(t, path, filePrefix, yesterday) != main {
		t.Error("the next day")
	}
	info, err := os.Stat(filepath.Join(path, filePrefix+dayOf(now)+fileSuffix))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
}

func TestDirSurvivesRestartAndHalfLine(t *testing.T) {
	path := t.TempDir()
	newDirLog(t, path, time.Now).Info("before")
	f, err := os.OpenFile(filepath.Join(path, filePrefix+dayOf(time.Now())+fileSuffix), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"time":"2026-`) // Baxter was killed here
	_ = f.Close()
	log := newDirLog(t, path, time.Now)
	log.Info("after")
	got, err := collectLogs(t, log, time.Hour, "")
	if err != nil || len(got.Lines) != 2 || got.Truncated ||
		!strings.Contains(string(got.Lines[0]), "before") || !strings.Contains(string(got.Lines[1]), "after") {
		t.Errorf("%q, %v", got.Lines, err)
	}
}

func TestSinceDropsOldestFirst(t *testing.T) {
	path := t.TempDir()
	log := newDirLog(t, path, time.Now, WithWindowMaxBytes(1000))
	for range 100 {
		log.Info("line")
	}
	log.Info("last")
	got, err := collectLogs(t, log, time.Hour, "")
	size := len(bytes.Join(got.Lines, nil))
	if err != nil || !got.Truncated || size > 1000 || size < 800 || !strings.Contains(string(got.Lines[len(got.Lines)-1]), "last") {
		t.Errorf("%d bytes, truncated %v, %v", size, got.Truncated, err)
	}
	if got, err := New(io.Discard, 0).ReadLogs(t.Context(), 8*24*time.Hour, ""); err != ErrNotKept {
		t.Errorf("without a directory: %v, %v", got, err)
	}
}

// Strangers cannot fill the disk, and a disk that is full does not stop Baxter.
func TestDirLimits(t *testing.T) {
	path := t.TempDir()
	dir, err := OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	dir.maxOther = 500
	var out bytes.Buffer
	log := New(&out, 0, WithDir(dir))
	for range 100 {
		log.Warn("stranger", Unauthenticated())
	}
	if got := readDay(t, path, unauthenticatedFilePrefix, time.Now()); len(got) > 500 || len(got) < 300 {
		t.Errorf("%d bytes from strangers", len(got))
	}
	_ = dir.main.f.Close() // every write now fails
	log.Info("one")
	log.Info("two")
	if s := out.String(); strings.Count(s, "log_file_write_failed") != 1 || !strings.Contains(s, "two") {
		t.Errorf("output: %s", s)
	}
}
