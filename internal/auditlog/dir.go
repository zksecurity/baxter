package auditlog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// The files of a day, in UTC. Lines caused by peers that Baxter has not authenticated have
	// their own file, as anyone who can reach a listener can cause them.
	filePrefix                = "baxter-"
	unauthenticatedFilePrefix = "unauthenticated-"
	policyInputPrefix         = "policy-input-"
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
	traceMu  sync.Mutex
	trace    dayFile
}

// dayFile is the open file of a day. The output writer protects the two
// log files. The private policy trace has its own lock.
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
		main: dayFile{prefix: filePrefix}, other: dayFile{prefix: unauthenticatedFilePrefix},
		trace: dayFile{prefix: policyInputPrefix}}
	if err := d.main.open(path, dayOf(time.Now())); err != nil {
		return nil, fmt.Errorf("log directory: %w", err)
	}
	return d, nil
}

// WithDir also writes every line to dir. Logger.ReadLogs then reads from it.
func WithDir(dir *Dir) Option {
	return func(o *options) { o.dir = dir }
}

// WithPolicyTrace enables local diagnostics for just one enrollment.
// Neither -verbose nor an archive directory alone enables capture.
func WithPolicyTrace(agent string) Option {
	return func(o *options) { o.traceAgent = agent }
}

// PolicyTrace bypasses the log, including stderr, the owner UI and even
// unscoped bx logs. A separate lock keeps disk I/O off the service lock.
func (l *Logger) PolicyTrace(agent, decision string) func(json.RawMessage, string) {
	if l == nil || l.dir == nil || agent == "" || agent != l.traceAgent || decision == "" {
		return nil
	}
	return func(input json.RawMessage, answer string) {
		now := time.Now().UTC()
		line, err := json.Marshal(map[string]any{
			"time": now, "agent_id": agent, "decision_id": decision, "policy_input": input, "answer": answer,
		})
		if err == nil {
			err = l.dir.writePolicyTrace(dayOf(now), append(line, '\n'))
		}
		if err != nil {
			l.Warn("policy_trace_write_failed", "agent_id", agent, "decision_id", decision)
		}
	}
}

func (d *Dir) writePolicyTrace(day string, line []byte) error {
	d.traceMu.Lock()
	defer d.traceMu.Unlock()
	if d.trace.f == nil || d.trace.day != day {
		if err := d.trace.open(d.path, day); err != nil {
			return err
		}
	}
	return d.trace.write(line)
}

func dayOf(t time.Time) string { return t.UTC().Format(time.DateOnly) }

func (f *dayFile) open(dir, day string) error {
	path := filepath.Join(dir, f.prefix+day+fileSuffix)
	const flags = os.O_CREATE | os.O_RDWR | os.O_APPEND
	var file *os.File
	var err error
	if f.prefix == policyInputPrefix {
		file, err = openRecent(path, flags)
	} else {
		file, err = os.OpenFile(path, flags, 0o600)
	}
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
