package tlsutil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/quic-go/quic-go"
)

var errTooManyHandshakes = errors.New("too many unfinished handshakes")

type handshakeKey struct{}

// handshakes limits connections that have not finished their handshake. The
// listener reports a connection only afterwards, so the limits of AgentQUIC do
// not see them.
type handshakes struct {
	limit int

	mu      sync.Mutex
	open    int
	address map[netip.Prefix]int
}

func newHandshakes(limit int) *handshakes {
	return &handshakes{limit: limit, address: make(map[netip.Prefix]int)}
}

// verify makes clients prove their address, for one more round trip, once
// there are more unfinished handshakes than usual.
func (h *handshakes) verify(net.Addr) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.open >= h.limit/8
}

// start counts a handshake until finish, or until the connection ends. An
// address that is not verified can be forged, so it has no limit of its own:
// others could use it up.
func (h *handshakes) start(ctx context.Context, client *quic.ClientInfo) (context.Context, error) {
	from := addressGroup(client.RemoteAddr)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.open >= h.limit || client.AddrVerified && h.address[from] >= max(1, h.limit/4) {
		return nil, errTooManyHandshakes
	}
	h.open++
	h.address[from]++
	done := sync.OnceFunc(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.open--
		if h.address[from]--; h.address[from] == 0 {
			delete(h.address, from)
		}
	})
	context.AfterFunc(ctx, done)
	return context.WithValue(ctx, handshakeKey{}, done), nil
}

// finish ends the count of a connection whose handshake is complete.
func (h *handshakes) finish(c *quic.Conn) {
	if done, ok := c.Context().Value(handshakeKey{}).(func()); ok {
		done()
	}
}
