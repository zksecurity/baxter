package auditlog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// LogRead pins one snapshot until Close. Counting and delivering the same
// records in separate passes keeps Content-Length (so a canceled response
// is detectably short) without buffering the whole week.
type LogRead struct {
	Lines, Bytes int
	Truncated    bool
	files        []logSection
	memory       [][]byte
	start        time.Time
	agent        []byte
}

type logSection struct {
	f          *os.File
	begin, end int64
}

// ReadLogs selects the newest entries within the shared byte budget before
// applying an agent filter. Do not hold the writer lock while reading.
func (l *Logger) ReadLogs(ctx context.Context, span time.Duration, agent string) (*LogRead, error) {
	out := &LogRead{agent: []byte(agent)}
	if l == nil || l.window == nil {
		return out, nil
	}
	w := l.window
	out.start = w.now().Add(-span)
	var err error
	switch {
	case l.dir != nil:
		err = out.archive(l.dir, int64(w.maxBytes))
	case span > WindowSpan:
		return nil, ErrNotKept
	default:
		w.mu.Lock()
		if r := w.recent; r != nil {
			err = r.snapshot(out)
		}
		w.mu.Unlock()
		if err == nil && len(out.files) == 0 {
			s := w.snapshot(span)
			if agent != "" {
				s.KeepAgent(agent)
				out.agent = nil
			}
			out.memory, out.Truncated = s.Lines, s.Truncated
		}
	}
	if err == nil {
		err = out.Each(ctx, func(line []byte) error {
			out.Lines++
			out.Bytes += len(line)
			return nil
		})
	}
	if err != nil {
		out.Close()
		return nil, err
	}
	return out, nil
}

func (r *LogRead) Close() {
	for _, part := range r.files {
		_ = part.f.Close()
	}
	r.files, r.memory = nil, nil
}

// Each passes complete, newline-terminated records in write order. The
// bytes are valid only until the callback returns.
func (r *LogRead) Each(ctx context.Context, visit func([]byte) error) error {
	emit := func(line []byte) error {
		if len(r.agent) != 0 && !belongsToAgent(line, r.agent) {
			return nil
		}
		return visit(line)
	}
	for _, line := range r.memory {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(line); err != nil {
			return err
		}
	}
	for _, part := range r.files {
		if err := part.scan(ctx, func(at time.Time, line []byte) error {
			if at.After(r.start) {
				return emit(line)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Keep the newline for the wire format. A crash can leave an unterminated
// final record. It must not be joined to the next event.
func splitLine(p []byte, eof bool) (int, []byte, error) {
	if i := bytes.IndexByte(p, '\n'); i >= 0 {
		return i + 1, p[:i+1], nil
	}
	if eof {
		return len(p), nil, nil
	}
	return 0, nil, nil
}

func (s logSection) scan(ctx context.Context, visit func(time.Time, []byte) error) error {
	in := io.NewSectionReader(s.f, s.begin, s.end-s.begin)
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 64<<10), memoryWindowBytes+1)
	scan.Split(splitLine)
	for scan.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := scan.Bytes()
		at, ok := lineTime(line)
		if !ok {
			continue // incomplete record in a daily archive
		}
		if err := visit(at, line); err != nil {
			return err
		}
	}
	return scan.Err()
}

func (r *LogRead) archive(dir *Dir, left int64) error {
	entries, err := os.ReadDir(dir.path)
	if err != nil {
		return err
	}
	for _, entry := range slices.Backward(entries) {
		day, ok := strings.CutPrefix(entry.Name(), filePrefix)
		day, isLog := strings.CutSuffix(day, fileSuffix)
		if !ok || !isLog || day < dayOf(r.start) {
			continue
		}
		if _, err := time.Parse(time.DateOnly, day); err != nil {
			continue
		}
		f, err := os.Open(filepath.Join(dir.path, entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return err
		}
		s := logSection{f, 0, info.Size()}
		if s.end > left {
			s.begin = s.end - left
			// Start at a full line. A query entirely inside the retained
			// portion should not warn that an older query was truncated.
			in := bufio.NewReader(io.NewSectionReader(f, s.begin-1, left+1))
			s.begin--
			for {
				part, err := in.ReadSlice('\n')
				s.begin += int64(len(part))
				if err != bufio.ErrBufferFull {
					if err != nil && err != io.EOF {
						_ = f.Close()
						return err
					}
					break
				}
			}
			r.Truncated = true
			if first, _ := in.ReadSlice('\n'); len(first) > 0 {
				if stamp, ok := lineTime(first); ok && !stamp.After(r.start) {
					r.Truncated = false
				}
			}
		}
		r.files = append(r.files, s)
		if s.end > left {
			break
		}
		left -= s.end
	}
	slices.Reverse(r.files)
	return nil
}
