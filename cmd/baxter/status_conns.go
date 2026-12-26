package main

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"
)

// anonymousStatusIdle is how long an owner UI connection may be idle before
// anyone signed in on it. The server's IdleTimeout applies afterwards.
const anonymousStatusIdle = 10 * time.Second

type statusConnKey struct{}

// statusConns closes idle owner UI connections that never carried a
// signed-in request.
type statusConns struct {
	idle  time.Duration
	mu    sync.Mutex
	conns map[net.Conn]*statusConn
}

type statusConn struct {
	signedIn bool
	expire   *time.Timer
}

func newStatusConns(idle time.Duration) *statusConns {
	return &statusConns{idle: idle, conns: make(map[net.Conn]*statusConn)}
}

// install sets the hooks of srv, whose handler must report signedIn.
func (s *statusConns) install(srv *http.Server) {
	next := srv.Handler
	// Not in the StateActive hook: net/http skips it for a request that
	// arrived in one piece on an idle connection.
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.update(r, func(c *statusConn) { c.stop() })
		next.ServeHTTP(w, r)
	})
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.conns[c] = &statusConn{}
		return context.WithValue(ctx, statusConnKey{}, c)
	}
	srv.ConnState = func(c net.Conn, state http.ConnState) {
		s.mu.Lock()
		defer s.mu.Unlock()
		sc := s.conns[c]
		if sc == nil {
			return
		}
		switch state {
		case http.StateIdle:
			sc.stop()
			if !sc.signedIn {
				sc.expire = time.AfterFunc(s.idle, func() { _ = c.Close() })
			}
		case http.StateClosed, http.StateHijacked:
			sc.stop()
			delete(s.conns, c)
		}
	}
}

// signedIn records that r, and so its connection, has a live session.
func (s *statusConns) signedIn(r *http.Request) {
	s.update(r, func(c *statusConn) { c.signedIn = true })
}

func (s *statusConns) update(r *http.Request, f func(*statusConn)) {
	c, _ := r.Context().Value(statusConnKey{}).(net.Conn)
	s.mu.Lock()
	defer s.mu.Unlock()
	if sc := s.conns[c]; sc != nil {
		f(sc)
	}
}

func (c *statusConn) stop() {
	if c.expire != nil {
		c.expire.Stop()
	}
}
