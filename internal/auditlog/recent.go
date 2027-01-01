package auditlog

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	recentName   = "recent.jsonl"
	segmentBytes = 16 << 20
)

// The first JSON line belongs to the file, not to an agent. Never mix
// namespaces or lose an in-window size warning across a restart.
type recentHeader struct {
	Instance  string    `json:"instance"`
	Namespace string    `json:"namespace"`
	DroppedAt time.Time `json:"dropped_at,omitzero"`
}

type segment struct {
	path        string
	begin, size int64
	last        time.Time
}

type recentLog struct {
	segment
	file        *os.File
	header      recentHeader
	older       []segment
	used, limit int64
	verbose     bool
}

// PersistWindow attaches the rolling JSON Lines file while the manager
// holds the namespace lock. Flush startup events once, without replaying
// anything into stderr or the live tail.
func (l *Logger) PersistWindow(dir, instance, namespace string) error {
	if l.dir != nil {
		return nil // -log-dir already persists the full archive
	}
	if instance == "" || namespace == "" || dir == "" {
		return errors.New("missing gateway log namespace")
	}
	w := l.window
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.recent != nil {
		return errors.New("recent log already open")
	}
	r := &recentLog{segment: segment{path: filepath.Join(dir, recentName)}, limit: int64(w.maxBytes),
		header: recentHeader{Instance: instance, Namespace: namespace}, verbose: l.Enabled(slog.LevelDebug)}
	defer func() {
		if w.recent == nil && r.file != nil {
			_ = r.file.Close()
		}
	}()
	now := w.now()
	w.pruneLocked(now)
	if err := r.open(now, w.capEvicted); err != nil {
		return err
	}
	for _, entry := range w.lines[w.head:] {
		if err := r.append(entry.at, entry.line); err != nil {
			return err
		}
	}
	w.recent = r
	return nil
}

func (w *lineWindow) closeRecentLocked() {
	if w.recent != nil {
		_ = w.recent.file.Close()
		w.recent = nil
	}
}

// CloseWindow detaches the recent log. The current process's bounded
// in-memory window remains available.
func (l *Logger) CloseWindow() {
	l.window.mu.Lock()
	defer l.window.mu.Unlock()
	l.window.closeRecentLocked()
}

func openRecent(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
			err = errors.New("expected a private regular log file")
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Rolled files are named after the timestamp of their last record. Read
// just their headers on unlock. Never remove an unrecognized file.
func (r *recentLog) open(now, dropped time.Time) error {
	dir := filepath.Dir(r.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		num, ok := strings.CutPrefix(entry.Name(), "recent-")
		num, suffix := strings.CutSuffix(num, fileSuffix)
		if !ok || !suffix || len(num) != 20 {
			continue
		}
		n, err := strconv.ParseInt(num, 10, 64)
		if err != nil || n <= 0 || fmt.Sprintf("%020d", n) != num {
			continue
		}
		old := segment{path: filepath.Join(dir, entry.Name()), last: time.Unix(0, n).UTC()}
		f, err := openRecent(old.path, os.O_RDONLY)
		if err != nil {
			return err
		}
		err = r.identify(f, &old)
		_ = f.Close()
		if err != nil {
			return err
		}
		r.older = append(r.older, old)
	}
	f, err := openRecent(r.path, os.O_RDWR|os.O_APPEND)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if f != nil {
		r.file = f
		if err := r.identify(f, &r.segment); err != nil {
			return err
		}
		// Only the active file can have a torn append. Preserve exactly
		// the complete lines. Log timestamps retain their age on restart.
		offset := r.begin
		scan := bufio.NewScanner(io.NewSectionReader(f, r.begin, r.size-r.begin))
		scan.Buffer(make([]byte, 8192), memoryWindowBytes+1)
		scan.Split(splitLine)
		for scan.Scan() {
			at, ok := lineTime(scan.Bytes())
			if !ok {
				return errors.New("invalid recent log entry")
			}
			offset += int64(len(scan.Bytes()))
			if at.After(r.last) {
				r.last = at
			}
		}
		if err := scan.Err(); err != nil {
			return err
		}
		if offset < r.size {
			if err := f.Truncate(offset); err != nil {
				return err
			}
			r.used -= r.size - offset
			r.size = offset
		}
	}
	if dropped.After(r.header.DroppedAt) {
		r.header.DroppedAt = dropped
		return r.roll(now, 0)
	}
	expired := len(r.older) > 0 && !r.older[0].last.After(now.Add(-WindowSpan))
	if f == nil || expired || !r.last.IsZero() && dayOf(now) != dayOf(r.last) {
		return r.roll(now, 0)
	}
	return nil
}

func (r *recentLog) identify(f *os.File, part *segment) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if r.used+info.Size() > r.limit {
		return errors.New("recent log exceeds size limit")
	}
	line, err := bufio.NewReader(f).ReadSlice('\n')
	var header recentHeader
	if err != nil || json.Unmarshal(line, &header) != nil || header.Instance != r.header.Instance || header.Namespace != r.header.Namespace {
		return errors.New("invalid or mismatched recent log header")
	}
	if header.DroppedAt.After(r.header.DroppedAt) {
		r.header.DroppedAt = header.DroppedAt
	}
	part.begin, part.size = int64(len(line)), info.Size()
	r.used += part.size
	return nil
}

func (r *recentLog) append(now time.Time, line []byte) error {
	if r.verbose {
		// -verbose alone does not opt into an archive of model calls.
		var meta struct{ Level slog.Level }
		if json.Unmarshal(line, &meta) != nil || meta.Level < slog.LevelInfo {
			return nil
		}
	}
	n := int64(len(line))
	if n > memoryWindowBytes || n+r.begin+64 > r.limit {
		r.header.DroppedAt = now
		return r.roll(now, 0)
	}
	if r.used+n > r.limit || r.size > r.begin && (r.size+n > segmentBytes || !now.UTC().Truncate(24*time.Hour).Equal(r.last.UTC().Truncate(24*time.Hour))) {
		if err := r.roll(now, n); err != nil {
			return err
		}
	}
	written, err := r.file.Write(line)
	r.size += int64(written)
	r.used += int64(written)
	if now.After(r.last) {
		r.last = now
	}
	return err
}

// Rotate by rename, never by rewriting the retained week. Readers pin
// the old files until delivery ends. Cap the total size including headers.
func (r *recentLog) roll(now time.Time, extra int64) error {
	if r.file != nil {
		if err := r.file.Close(); err != nil {
			return err
		}
		r.file = nil
		if r.size > r.begin {
			closed := r.segment
			if n := len(r.older); n > 0 && !closed.last.After(r.older[n-1].last) {
				closed.last = r.older[n-1].last.Add(time.Nanosecond)
			}
			closed.path = filepath.Join(filepath.Dir(r.path), fmt.Sprintf("recent-%020d.jsonl", closed.last.UnixNano()))
			if err := os.Rename(r.path, closed.path); err != nil {
				return err
			}
			r.older = append(r.older, closed)
		} else {
			r.used -= r.size
		}
	}
	cutoff := now.Add(-WindowSpan)
	var header []byte
	for {
		data, err := json.Marshal(r.header)
		if err != nil {
			return err
		}
		header = append(data, '\n')
		fits := r.used+int64(len(header))+extra <= r.limit
		if len(r.older) == 0 {
			if !fits {
				return errors.New("recent log exceeds size limit")
			}
			break
		}
		old := r.older[0]
		if fits && old.last.After(cutoff) {
			break
		}
		if err := os.Remove(old.path); err != nil {
			return err
		}
		if old.last.After(cutoff) && old.last.After(r.header.DroppedAt) {
			r.header.DroppedAt = old.last
		}
		r.used -= old.size
		r.older = r.older[1:]
	}
	tmp := r.path + ".new"
	f, err := openRecent(tmp, os.O_RDWR|os.O_CREATE|os.O_APPEND)
	if err != nil {
		return err
	}
	defer func() {
		if r.file != f {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Write(header); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.path); err != nil {
		return err
	}
	r.file = f
	r.begin, r.size, r.last = int64(len(header)), int64(len(header)), time.Time{}
	r.used += r.size
	return nil
}

func (r *recentLog) snapshot(read *LogRead) error {
	read.Truncated = r.header.DroppedAt.After(read.start)
	add := func(part segment) error {
		f, err := openRecent(part.path, os.O_RDONLY)
		if err != nil {
			return err
		}
		read.files = append(read.files, logSection{f, part.begin, part.size})
		return nil
	}
	for _, part := range r.older {
		if part.last.After(read.start) {
			if err := add(part); err != nil {
				return err
			}
		}
	}
	return add(r.segment)
}
