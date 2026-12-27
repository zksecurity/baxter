package shadow

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const (
	logName    = "shadow.jsonl"
	oldLogName = "shadow.1.jsonl"
)

// maxLog is when a new file starts. Only one old file is kept.
var maxLog int64 = 32 << 20

// logFile holds parts of conversations, so only the user of Baxter may read it.
type logFile struct {
	mu   sync.Mutex
	dir  string
	file *os.File
	size int64
}

func openLog(dir string) (*logFile, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("the folder for the shadow log cannot be created")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("the folder for the shadow log has to be a real folder that only Baxter can read (mode 0700)")
	}
	l := &logFile{dir: dir}
	return l, l.open()
}

func (l *logFile) open() error {
	f, err := os.OpenFile(filepath.Join(l.dir, logName), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("the shadow log cannot be opened")
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	l.file, l.size = f, info.Size()
	return nil
}

func (l *logFile) write(e Entry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil && l.size > 0 && l.size+int64(len(line)) > maxLog {
		_ = l.file.Close()
		l.file = nil
		if err := os.Rename(filepath.Join(l.dir, logName), filepath.Join(l.dir, oldLogName)); err != nil {
			return err
		}
	}
	if l.file == nil {
		if err := l.open(); err != nil {
			return err
		}
	}
	n, err := l.file.Write(line)
	l.size += int64(n)
	return err
}

func (l *logFile) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}
