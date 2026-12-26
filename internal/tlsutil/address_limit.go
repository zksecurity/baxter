package tlsutil

import (
	"net"
	"net/netip"
	"sync"
)

type addressLimitListener struct {
	net.Listener
	limit    int
	onRefuse func(from netip.Prefix)
	mu       sync.Mutex
	active   map[netip.Prefix]int
}

// LimitPerAddress closes a new connection when its address, or /64 network
// for IPv6, already has limit open. onRefuse is called from Accept.
func LimitPerAddress(ln net.Listener, limit int, onRefuse func(from netip.Prefix)) net.Listener {
	return &addressLimitListener{Listener: ln, limit: limit, onRefuse: onRefuse, active: make(map[netip.Prefix]int)}
}

func (l *addressLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		from := addressGroup(c.RemoteAddr())
		if l.enter(from) {
			return &addressLimitConn{Conn: c, leave: sync.OnceFunc(func() { l.leave(from) })}, nil
		}
		_ = c.Close()
		if l.onRefuse != nil {
			l.onRefuse(from)
		}
	}
}

func (l *addressLimitListener) enter(from netip.Prefix) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active[from] >= l.limit {
		return false
	}
	l.active[from]++
	return true
}

func (l *addressLimitListener) leave(from netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active[from]--; l.active[from] == 0 {
		delete(l.active, from)
	}
}

type addressLimitConn struct {
	net.Conn
	leave func()
}

func (c *addressLimitConn) Close() error {
	defer c.leave()
	return c.Conn.Close()
}
