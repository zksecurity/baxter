// Package clichat carries what an operator typed into bx-session to the policy
// agent. bx-session runs coding agents outside of Baxter's control, and
// records the operator's words itself. Nothing here reads a transcript, a hook or
// any other output of those programs as the words of a person.
package clichat

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	Claude = "claude"
	Codex  = "codex"
	ACP    = "acp"

	maxBytes = 8 << 20

	journalName = "journal.jsonl"
	lockName    = "lock"
)

var (
	// ErrClosed reports a conversation whose launcher is not running. An agent
	// that outlives its operator's terminal must not act on earlier words.
	ErrClosed = errors.New("the conversation is not open")

	validID = regexp.MustCompile(`^cli-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// ValidID reports whether id names a conversation. It is also a directory name.
func ValidID(id string) bool { return validID.MatchString(id) }

// NewUUID returns a random version 4 UUID.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// record is one line of the journal. Seq makes a lost line visible.
type record struct {
	Seq int `json:"seq"`
	convscope.Turn
}

// Journal is the conversation of one session. The launcher reserves the
// session with lock. A separate lock on file tells the bridge when it is live.
type Journal struct {
	lock, file *os.File
	seq, size  int
	last       time.Time
	err        error
}

// OpenJournal reserves the session without publishing its past instructions.
// Call Activate after the terminal, enrollment and child process are ready.
func OpenJournal(dir string) (*Journal, error) {
	lock, err := os.OpenFile(filepath.Join(dir, lockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("this session is already open in another terminal")
		}
		return nil, err
	}
	j := &Journal{lock: lock}
	if err := j.load(filepath.Join(dir, journalName)); err != nil {
		j.Close()
		return nil, err
	}
	return j, nil
}

// Activate makes the journal readable through the bridge until Close or a
// launcher crash. A bridge check can hold a shared lock for a moment.
func (j *Journal) Activate() error {
	if j.err != nil {
		return j.err
	}
	return unix.Flock(int(j.file.Fd()), unix.LOCK_EX)
}

func (j *Journal) load(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	j.file = f
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxBytes {
		return errors.New("the conversation is too long")
	}
	// A line without its end was never forwarded to the agent: Append
	// returns only once all of it is on the disk.
	whole := data[:bytes.LastIndexByte(data, '\n')+1]
	turns, err := parse(whole)
	if err != nil {
		return err
	}
	if len(whole) < len(data) {
		if err := f.Truncate(int64(len(whole))); err != nil {
			return err
		}
	}
	j.seq, j.size = len(turns), len(whole)
	if len(turns) > 0 {
		j.last = turns[len(turns)-1].At
	}
	return nil
}

// Append records turns before anything acts on them. After a failure the
// conversation is closed: a message that could not be recorded may have been
// one that withdraws permission.
func (j *Journal) Append(turns ...convscope.Turn) error {
	if j.err != nil {
		return j.err
	}
	var data []byte
	now := time.Now().UTC()
	if now.Before(j.last) {
		now = j.last
	}
	for i, t := range turns {
		t.At = now
		line, err := strictjson.Marshal(record{j.seq + i, t})
		if err != nil {
			return j.fail(err)
		}
		data = append(append(data, line...), '\n')
	}
	if j.size+len(data) > maxBytes {
		return j.fail(errors.New("the conversation is too long"))
	}
	if _, err := j.file.Write(data); err != nil {
		return j.fail(err)
	}
	if err := j.file.Sync(); err != nil {
		return j.fail(err)
	}
	j.seq, j.size, j.last = j.seq+len(turns), j.size+len(data), now
	return nil
}

func (j *Journal) fail(err error) error {
	j.Close()
	j.err = fmt.Errorf("could not record the message, so Baxter no longer uses this conversation: %w", err)
	return j.err
}

// Close ends the conversation for Baxter until it is opened again.
func (j *Journal) Close() {
	if j.err == nil {
		j.err = ErrClosed
	}
	if j.file != nil {
		j.file.Close()
	}
	j.lock.Close()
}

func parse(data []byte) ([]convscope.Turn, error) {
	if len(data) > maxBytes {
		return nil, errors.New("the conversation is too long")
	}
	turns := []convscope.Turn{}
	for line := range bytes.Lines(data) {
		var r record
		if err := strictjson.Unmarshal(line, &r); err != nil || line[len(line)-1] != '\n' || r.Seq != len(turns) {
			return nil, errors.New("the journal is damaged")
		}
		turns = append(turns, r.Turn)
	}
	return turns, check(turns)
}

// check holds on both sides of the bridge.
func check(turns []convscope.Turn) error {
	for i, t := range turns {
		if t.Author != convscope.Parent && t.Author != convscope.Child || t.At.IsZero() || i > 0 && t.At.Before(turns[i-1].At) {
			return errors.New("a message has no author or is out of order")
		}
	}
	return nil
}

// read returns the conversation of a session that is open now.
func read(dir string) ([]convscope.Turn, error) {
	active := func(f *os.File) bool {
		return errors.Is(unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB), unix.EWOULDBLOCK)
	}
	// A read can meet the launcher in the middle of a write.
	for try := 0; ; try++ {
		f, err := os.Open(filepath.Join(dir, journalName))
		if err != nil {
			return nil, err
		}
		if !active(f) {
			f.Close()
			return nil, ErrClosed
		}
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			f.Close()
			return nil, err
		}
		turns, err := parse(data)
		live := active(f)
		f.Close()
		if !live {
			return nil, ErrClosed
		}
		if err == nil || try == 5 {
			return turns, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Session is what the launcher keeps to resume a session. Options belong to it.
type Session struct {
	ID        string          `json:"id"`
	Agent     string          `json:"agent"`
	StartedAt time.Time       `json:"started_at"`
	Native    string          `json:"native,omitempty"` // the program's own ID of the conversation
	Options   json.RawMessage `json:"options,omitempty"`
}

const sessionName = "session.json"

func validAgent(agent string) bool {
	return agent == Claude || agent == Codex || agent == ACP
}

func (s Session) Save(dir string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, sessionName+".new")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, sessionName))
}

func LoadSession(sessions, id string) (Session, error) {
	var s Session
	if !ValidID(id) {
		return s, errors.New("not a session ID")
	}
	data, err := os.ReadFile(filepath.Join(sessions, id, sessionName))
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil || s.ID != id || !validAgent(s.Agent) {
		return s, errors.New("the session file is damaged")
	}
	return s, nil
}
