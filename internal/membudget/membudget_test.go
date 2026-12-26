package membudget

import (
	"bytes"
	"errors"
	"testing"
	"testing/iotest"
)

func TestBudget(t *testing.T) {
	b := &Budget{Total: 100, PerAgent: 60}
	grow := func(r *Reservation, size int64, want error) {
		t.Helper()
		if err := r.Grow(size); !errors.Is(err, want) {
			t.Errorf("grow to %d: %v", size, err)
		}
	}
	b.For("a").Release() // of nothing
	a1, a2, c := b.For("a"), b.For("a"), b.For("c")
	grow(a1, 40, nil)
	grow(a1, 10, nil) // it does not shrink
	grow(a2, 30, ErrBusy)
	grow(a2, 20, nil)
	grow(c, 50, ErrBusy)
	grow(c, 40, nil)
	a1.Release()
	a1.Release()
	grow(c, 60, nil)
	a2.Release()
	c.Release()
	if b.held != 0 || len(b.agents) != 0 {
		t.Errorf("left over: %d, %v", b.held, b.agents)
	}
}

func TestReadAll(t *testing.T) {
	b := &Budget{Total: 64 << 10, PerAgent: 64 << 10}
	for size, want := range map[int]error{0: nil, 1: nil, 4096: nil, 4097: nil, 32<<10 - 1: nil, 32 << 10: ErrBusy, 65 << 10: ErrBusy} {
		r, data := b.For("a"), bytes.Repeat([]byte("x"), size)
		got, err := r.ReadAll(iotest.HalfReader(bytes.NewReader(data)))
		if !errors.Is(err, want) || err == nil && !bytes.Equal(got, data) {
			t.Errorf("%d bytes: %d, %v", size, len(got), err)
		}
		r.Release()
	}
	broken := errors.New("broken")
	if _, err := b.For("a").ReadAll(iotest.ErrReader(broken)); err != broken {
		t.Error(err)
	}
}
