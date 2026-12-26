// Package membudget limits the memory that requests of agents hold, for each agent and in
// total.
package membudget

import (
	"errors"
	"io"
	"sync"
)

// ErrBusy means that others, or other requests of the same agent, hold the memory.
var ErrBusy = errors.New("too many large requests at once")

// Budget counts bytes. The zero value has no room.
type Budget struct {
	Total, PerAgent int64

	mu     sync.Mutex
	held   int64
	agents map[string]int64
}

// Reservation is the part of one request. It is not for concurrent use.
type Reservation struct {
	budget *Budget
	agent  string
	held   int64
}

// For starts a reservation of 0 bytes. The caller has to Release it.
func (b *Budget) For(agent string) *Reservation { return &Reservation{budget: b, agent: agent} }

// Grow raises the reservation to size bytes, or returns ErrBusy.
func (r *Reservation) Grow(size int64) error {
	b, more := r.budget, size-r.held
	if more <= 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.held+more > b.Total || b.agents[r.agent]+more > b.PerAgent {
		return ErrBusy
	}
	if b.agents == nil {
		b.agents = map[string]int64{}
	}
	b.held += more
	b.agents[r.agent] += more
	r.held = size
	return nil
}

// shrink lowers the reservation to size bytes.
func (r *Reservation) shrink(size int64) {
	b, less := r.budget, r.held-size
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held -= less
	b.agents[r.agent] -= less
	r.held = size
}

// Release gives everything back. It can be called again.
func (r *Reservation) Release() {
	if r.held == 0 {
		return
	}
	b := r.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held -= r.held
	if b.agents[r.agent] -= r.held; b.agents[r.agent] == 0 {
		delete(b.agents, r.agent)
	}
	r.held = 0
}

// ReadAll is io.ReadAll with a reservation for the buffer. The caller limits src.
func (r *Reservation) ReadAll(src io.Reader) ([]byte, error) {
	var buf []byte
	for {
		if len(buf) == cap(buf) {
			// Both buffers exist while one is copied to the other.
			old, size := cap(buf), max(4096, 2*cap(buf))
			if err := r.Grow(int64(old + size)); err != nil {
				return nil, err
			}
			buf = append(make([]byte, 0, size), buf...)
			r.shrink(int64(size))
		}
		n, err := src.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}
