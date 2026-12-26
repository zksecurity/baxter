package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/tlsutil"
)

const (
	defaultMaxStatusConnections = 128
	// anonymousStatusIdle is how long an owner UI connection may be idle before
	// anyone signed in on it. The server's IdleTimeout applies afterwards.
	anonymousStatusIdle = 10 * time.Second
)

type statusConnKey struct{}

// statusConns limits the owner UI connections. When all places are taken, a
// new connection gets the place of one on which nobody signed in. It also
// closes such connections when they are idle.
type statusConns struct {
	limit int
	idle  time.Duration
	// onFull is called from Accept with the address that lost a connection.
	onFull func(from netip.Prefix)

	mu   sync.Mutex
	open []*statusConn // oldest first
}

// statusConn is the raw connection below TLS, so it holds its place from
// before the handshake. statusConns.mu guards the fields after from.
type statusConn struct {
	net.Conn
	conns     *statusConns
	from      netip.Prefix
	signedIn  bool
	running   bool // a request is in the handler
	idleSince time.Time
	expire    *time.Timer
}

func (c *statusConn) Close() error {
	c.conns.mu.Lock()
	c.conns.remove(c)
	c.conns.mu.Unlock()
	return c.Conn.Close()
}

type statusListener struct {
	net.Listener
	conns *statusConns
}

func (s *statusConns) listen(ln net.Listener) net.Listener {
	return &statusListener{Listener: ln, conns: s}
}

func (l *statusListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		c := &statusConn{Conn: raw, conns: l.conns, from: tlsutil.AddressGroup(raw.RemoteAddr())}
		loser := l.conns.add(c)
		if loser != nil {
			_ = loser.Conn.Close()
			if l.conns.onFull != nil {
				l.conns.onFull(loser.from)
			}
		}
		if loser != c {
			return c, nil
		}
	}
}

// add gives c a place and returns the connection to close for it, if any. That
// is c itself when someone signed in on all others.
func (s *statusConns) add(c *statusConn) *statusConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	var loser *statusConn
	if len(s.open) >= s.limit {
		if loser = s.loser(c.from); loser == nil {
			return c
		}
		s.remove(loser)
	}
	s.open = append(s.open, c)
	return loser
}

// loser returns the connection to close for a new one: of the address with the
// most connections without a sign-in, the oldest that runs no request, or else
// the oldest. The new one counts too, so that an address pays for its own.
func (s *statusConns) loser(newFrom netip.Prefix) *statusConn {
	count := map[netip.Prefix]int{newFrom: 1}
	for _, c := range s.open {
		if !c.signedIn {
			count[c.from]++
		}
	}
	var loser *statusConn
	for _, c := range s.open {
		if c.signedIn {
			continue
		}
		if loser == nil || count[c.from] > count[loser.from] ||
			count[c.from] == count[loser.from] && loser.running && !c.running {
			loser = c
		}
	}
	return loser
}

// remove frees the place of c and reports whether it still had one. The caller
// holds s.mu.
func (s *statusConns) remove(c *statusConn) bool {
	i := slices.Index(s.open, c)
	if i < 0 {
		return false
	}
	s.open = slices.Delete(s.open, i, i+1)
	if c.expire != nil {
		c.expire.Stop()
	}
	return true
}

// install sets the hooks of srv, whose handler must report signedIn and whose
// listener must come from listen.
func (s *statusConns) install(srv *http.Server) {
	next := srv.Handler
	// Not in the StateActive hook: net/http skips it for a request that
	// arrived in one piece on an idle connection.
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.update(r, func(c *statusConn) { c.running = true })
		next.ServeHTTP(w, r)
	})
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, statusConnKey{}, rawStatusConn(c))
	}
	srv.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateIdle {
			s.setIdle(rawStatusConn(c), c)
		}
	}
}

func rawStatusConn(c net.Conn) *statusConn {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	return c.(*statusConn)
}

// setIdle records that c finished a request. whole is c with its TLS layer.
func (s *statusConns) setIdle(c *statusConn, whole net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.running = false
	if c.signedIn || !slices.Contains(s.open, c) {
		return
	}
	c.idleSince = time.Now()
	if c.expire != nil {
		c.expire.Stop()
	}
	c.expire = time.AfterFunc(s.idle, func() {
		if s.expired(c) {
			_ = whole.Close()
		}
	})
}

// expired takes the place of c if it is still idle without a sign-in. Stopping
// a timer does not stop a call that already started, so this checks again.
func (s *statusConns) expired(c *statusConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.signedIn || c.running || time.Since(c.idleSince) < s.idle {
		return false
	}
	return s.remove(c)
}

// signedIn records that r, and so its connection, has a live session.
func (s *statusConns) signedIn(r *http.Request) {
	s.update(r, func(c *statusConn) { c.signedIn = true })
}

// update changes the connection of r. It ends a request whose connection was
// just closed, as it must not take effect when nobody gets the answer.
func (s *statusConns) update(r *http.Request, f func(*statusConn)) {
	c := r.Context().Value(statusConnKey{}).(*statusConn)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.open, c) {
		panic(http.ErrAbortHandler)
	}
	f(c)
}
