package auditlog

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// The files of a day, in UTC. Lines caused by peers that Baxter has not authenticated have
	// their own file, as anyone who can reach a listener can cause them.
	filePrefix                = "baxter-"
	unauthenticatedFilePrefix = "unauthenticated-"
	fileSuffix                = ".jsonl"

	// maxUnauthenticatedBytes limits the second file of a day, so that a stranger cannot fill the disk.
	maxUnauthenticatedBytes = 256 << 20
)

// Dir keeps the whole log in files, one for each day. It never deletes one.
type Dir struct {
	path     string
	maxOther int64
	main     dayFile
	other    dayFile
	failing  bool
}

// dayFile is the open file of a day. The lock of outputWriter guards it.
type dayFile struct {
	prefix, day string
	f           *os.File
	size        int64
	torn        bool // the file ends in the middle of a line
}

// OpenDir prepares path, which it makes if needed, and checks that it can write there.
func OpenDir(path string) (*Dir, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("log directory: %w", err)
	}
	d := &Dir{path: path, maxOther: maxUnauthenticatedBytes,
		main: dayFile{prefix: filePrefix}, other: dayFile{prefix: unauthenticatedFilePrefix}}
	if err := d.main.open(path, dayOf(time.Now())); err != nil {
		return nil, fmt.Errorf("log directory: %w", err)
	}
	return d, nil
}

// WithDir also writes every line to dir. Logger.ReadLogs then reads from it.
func WithDir(dir *Dir) Option {
	return func(o *options) { o.dir = dir }
}

func dayOf(t time.Time) string { return t.UTC().Format(time.DateOnly) }

func (f *dayFile) open(dir, day string) error {
	file, err := os.OpenFile(filepath.Join(dir, f.prefix+day+fileSuffix), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	if f.f != nil {
		_ = f.f.Close()
	}
	f.f, f.day, f.size, f.torn = file, day, info.Size(), false
	if f.size > 0 {
		last := make([]byte, 1)
		_, err := file.ReadAt(last, f.size-1)
		f.torn = err != nil || last[0] != '\n'
	}
	return nil
}

func (f *dayFile) write(line []byte) error {
	if f.torn {
		line = append([]byte("\n"), line...)
	}
	n, err := f.f.Write(line)
	f.size += int64(n)
	if n > 0 {
		f.torn = err != nil
	}
	return err
}

// add writes a line. It returns an error only for the first of several failures in a row.
func (d *Dir) add(now time.Time, line []byte, authenticated bool) error {
	f := &d.main
	if !authenticated {
		f = &d.other
	}
	err := func() error {
		if day := dayOf(now); f.f == nil || f.day != day {
			if err := f.open(d.path, day); err != nil {
				return err
			}
		}
		if !authenticated && f.size+int64(len(line)) > d.maxOther {
			return nil
		}
		return f.write(line)
	}()
	first := err != nil && !d.failing
	d.failing = err != nil
	if first {
		return err
	}
	return nil
}

// lineTime returns the time of a whole line. slog writes it first.
func lineTime(line []byte) (time.Time, bool) {
	rest, ok := bytes.CutPrefix(line, []byte(`{"time":"`))
	if !ok || !bytes.HasSuffix(line, []byte("}\n")) {
		return time.Time{}, false
	}
	stamp, _, ok := bytes.Cut(rest, []byte(`"`))
	at, err := time.Parse(time.RFC3339Nano, string(stamp))
	return at, ok && err == nil
}
