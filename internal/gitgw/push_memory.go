package gitgw

import (
	"io"
	"sync"
	"time"
)

const (
	// smallPushCommandBytes is enough for a few hundred refs. The limits on
	// SSH connections bound the memory for such lists, so they always fit.
	smallPushCommandBytes = 64 << 10
	// maxPushMemoryBytes limits all larger command lists together, and
	// maxSessionPushMemoryBytes those of one session.
	maxPushMemoryBytes        = 256 << 20
	maxSessionPushMemoryBytes = maxPushCommandBytes

	// defaultPushCommandTimeout runs from the first byte of a command list.
	// Before that, git may wait for a pre-push hook.
	defaultPushCommandTimeout = time.Minute
)

// pushMemory counts the memory that command lists hold.
type pushMemory struct {
	mu       sync.Mutex
	total    int
	sessions map[string]int
}

func (m *pushMemory) forSession(id string) *pushReservation {
	return &pushReservation{memory: m, session: id}
}

// pushReservation is the part of one push. Only its own operation uses it.
type pushReservation struct {
	memory  *pushMemory
	session string
	held    int
}

// reserve raises the reservation to size bytes.
func (r *pushReservation) reserve(size int) error {
	if size <= smallPushCommandBytes || size <= r.held {
		return nil
	}
	m, more := r.memory, size-r.held
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.total+more > maxPushMemoryBytes || m.sessions[r.session]+more > maxSessionPushMemoryBytes {
		return ErrPushMemoryBusy
	}
	if m.sessions == nil {
		m.sessions = make(map[string]int)
	}
	m.total += more
	m.sessions[r.session] += more
	r.held = size
	return nil
}

func (r *pushReservation) release() {
	if r.held == 0 {
		return
	}
	m := r.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	m.total -= r.held
	if m.sessions[r.session] -= r.held; m.sessions[r.session] == 0 {
		delete(m.sessions, r.session)
	}
	r.held = 0
}

// pushCommandReader calls expire when the command list is not complete within
// timeout of its first byte. expire has to end a blocked read.
type pushCommandReader struct {
	r       io.Reader
	timeout time.Duration
	expire  func()
	timer   *time.Timer
}

func (p *pushCommandReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 && p.timer == nil {
		p.timer = time.AfterFunc(p.timeout, p.expire)
	}
	return n, err
}

// finish stops the timer and reports whether it had run out.
func (p *pushCommandReader) finish() bool {
	return p.timer != nil && !p.timer.Stop()
}
