package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/idp"
)

// TestStatusPageFewAddressesCannotTakeAllConnections takes all places from two
// addresses. An owner at a third one gets in and keeps the connection while
// others keep coming.
func TestStatusPageFewAddressesCannotTakeAllConnections(t *testing.T) {
	f := startReloadFixture(t, false)
	dialer := func(last byte) *net.Dialer {
		return &net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, last)}}
	}
	if probe, err := net.ListenTCP("tcp", dialer(2).LocalAddr.(*net.TCPAddr)); err != nil {
		t.Skipf("no second loopback address: %v", err)
	} else {
		_ = probe.Close()
	}
	flood := func() {
		t.Helper()
		for i := range 2 * defaultMaxStatusConnections {
			c, err := dialer(byte(1+2*(i%2))).Dial("tcp", f.gateway.statusAddr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}
	owner := newStatusHTTPClient(t, f.caPEM)
	defer owner.CloseIdleConnections()
	owner.Timeout = 5 * time.Second
	owner.Transport.(*http.Transport).DialContext = dialer(2).DialContext
	flood()
	for _, wantReused := range []bool{false, true} {
		reused := false
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+f.gateway.statusAddr+"/login", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := owner.Do(req)
		if err != nil {
			t.Fatalf("owner at another address: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || reused != wantReused {
			t.Fatalf("GET /login = %d, reused %v, want 200, %v", resp.StatusCode, reused, wantReused)
		}
		flood()
	}
}

type fakeStatusConn struct {
	net.Conn
	from   string
	closed bool
}

func (c *fakeStatusConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.from))
}

func (c *fakeStatusConn) Close() error {
	c.closed = true
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

type fakeStatusListener chan net.Conn

func (l fakeStatusListener) Accept() (net.Conn, error) {
	if c, ok := <-l; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (l fakeStatusListener) Close() error   { return nil }
func (l fakeStatusListener) Addr() net.Addr { return &net.TCPAddr{} }

// TestStatusConnsLoser fills all places and checks which connection a new one
// replaces. Names are address, state (s: signed in, r: runs a request).
func TestStatusConnsLoser(t *testing.T) {
	const a, b, c = "192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1"
	type conn struct{ from, state string }
	for name, tc := range map[string]struct {
		open []conn
		from string
		want int // index of the closed connection, -1: the new one
	}{
		"address with the most":         {[]conn{{a, ""}, {b, ""}, {b, ""}}, c, 1},
		"oldest of equals":              {[]conn{{a, ""}, {b, ""}, {c, ""}}, "192.0.2.4:1", 0},
		"new one counts":                {[]conn{{a, "s"}, {a, ""}, {b, ""}}, b, 2},
		"signed in does not count":      {[]conn{{a, "s"}, {a, "s"}, {a, ""}, {b, ""}, {b, ""}}, c, 3},
		"idle before running":           {[]conn{{a, "r"}, {a, ""}, {a, "r"}}, a, 1},
		"running elsewhere is no help":  {[]conn{{a, ""}, {b, "r"}, {b, "r"}}, c, 1},
		"all running":                   {[]conn{{a, "r"}, {a, "r"}}, a, 0},
		"all signed in":                 {[]conn{{a, "s"}, {b, "s"}}, c, -1},
		"IPv6 network is one address":   {[]conn{{a, ""}, {"[2001:db8::1]:1", ""}, {"[2001:db8::2]:1", ""}}, c, 1},
		"IPv4 in IPv6 is the same IPv4": {[]conn{{b, ""}, {a, ""}, {"[::ffff:192.0.2.1]:1", ""}}, c, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var full []netip.Prefix
			s := &statusConns{limit: len(tc.open), onFull: func(from netip.Prefix) { full = append(full, from) }}
			inner := make(fakeStatusListener, 1)
			ln := s.listen(inner)
			var all []*fakeStatusConn
			offer := func(from string) *fakeStatusConn {
				f := &fakeStatusConn{from: from}
				inner <- f
				return f
			}
			for _, o := range tc.open {
				all = append(all, offer(o.from))
				got, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				sc := rawStatusConn(got)
				sc.signedIn, sc.running = o.state == "s", o.state == "r"
			}
			if len(full) != 0 {
				t.Fatal("reported as full too early")
			}
			added := offer(tc.from)
			close(inner)
			if _, err := ln.Accept(); (err != nil) != (tc.want < 0) {
				t.Fatalf("Accept: %v", err)
			}
			if added.closed != (tc.want < 0) {
				t.Fatalf("new connection closed = %v", added.closed)
			}
			for i, c := range all {
				if c.closed != (i == tc.want) {
					t.Errorf("connection %d closed = %v, want %d closed", i, c.closed, tc.want)
				}
			}
			if len(full) != 1 || len(s.open) != len(tc.open) {
				t.Fatalf("reported %d times, %d open, want 1, %d", len(full), len(s.open), len(tc.open))
			}
		})
	}
}

// A connection that is closed twice frees one place only.
func TestStatusConnsCloseTwice(t *testing.T) {
	s := &statusConns{limit: 2}
	inner := make(fakeStatusListener, 2)
	ln := s.listen(inner)
	inner <- &fakeStatusConn{from: "192.0.2.1:1"}
	inner <- &fakeStatusConn{from: "192.0.2.1:2"}
	first, _ := ln.Accept()
	_, _ = ln.Accept()
	_ = first.Close()
	_ = first.Close()
	if len(s.open) != 1 {
		t.Fatalf("%d open, want 1", len(s.open))
	}
}

// TestStatusConnsLateTimer runs the end of an idle timer after the connection
// changed, as when it waited for the lock.
func TestStatusConnsLateTimer(t *testing.T) {
	const idle = 10 * time.Second
	for name, tc := range map[string]struct {
		change func(*statusConn)
		want   bool
	}{
		"still idle":      {func(*statusConn) {}, true},
		"request running": {func(c *statusConn) { c.running = true }, false},
		"signed in":       {func(c *statusConn) { c.signedIn = true }, false},
		"idle again":      {func(c *statusConn) { c.conns.setIdle(c, c) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &statusConns{limit: 1, idle: idle}
				raw := &fakeStatusConn{from: "192.0.2.1:1"}
				c := &statusConn{Conn: raw, conns: s}
				s.add(c)
				s.setIdle(c, c)
				c.expire.Stop() // the test makes the call instead
				time.Sleep(idle)
				tc.change(c)
				if got := s.expired(c); got != tc.want || (len(s.open) == 0) != tc.want {
					t.Fatalf("expired = %v, %d open, want %v", got, len(s.open), tc.want)
				}
				if c.expire != nil {
					c.expire.Stop()
				}
			})
		})
	}
}

// TestStatusConnsAbortsRequestOfClosedConnection checks that a request has no
// effect when its connection was closed before the handler or the sign-in
// check saw it.
func TestStatusConnsAbortsRequestOfClosedConnection(t *testing.T) {
	s := &statusConns{limit: 1}
	c := &statusConn{Conn: &fakeStatusConn{from: "192.0.2.1:1"}, conns: s}
	s.add(c)
	ran, evict := false, false
	srv := &http.Server{Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if evict {
			_ = c.Close()
		}
		s.signedIn(r)
		ran = true
	})}
	s.install(srv)
	serve := func() (aborted bool) {
		defer func() { aborted = recover() == http.ErrAbortHandler }()
		srv.Handler.ServeHTTP(nil, httptest.NewRequestWithContext(srv.ConnContext(t.Context(), c), http.MethodPost, "/", nil))
		return false
	}
	if serve() || !ran || !c.signedIn {
		t.Fatal("request on an open connection did not run")
	}
	ran, evict = false, true
	for range 2 { // closed during the request, then before it
		if !serve() || ran {
			t.Fatal("request on a closed connection ran")
		}
	}
}

// TestStatusPageAnonymousIdle checks that only connections that nobody
// signed in on are closed early, and not during a request.
func TestStatusPageAnonymousIdle(t *testing.T) {
	const idle = 300 * time.Millisecond
	f := startReloadFixture(t, false, func(o *gatewayOptions, _ *string) { o.anonymousStatusIdle = idle })
	base := "https://" + f.gateway.statusAddr
	client := newStatusHTTPClient(t, f.caPEM)
	defer client.CloseIdleConnections()
	// get returns whether the request reused a connection.
	get := func(path string) bool {
		t.Helper()
		reused := false
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, resp.StatusCode)
		}
		return reused
	}

	get("/login")
	time.Sleep(3 * idle)
	if get("/login") {
		t.Fatal("an anonymous connection stayed open past its idle timeout")
	}

	signInStatusUI(t, client, base, f.uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})
	get("/")
	time.Sleep(3 * idle)
	if !get("/") {
		t.Fatal("a signed-in connection was closed after the anonymous idle timeout")
	}
}

// TestStatusConnsKeepsActiveRequest sends the second request in one piece,
// for which net/http does not report StateActive.
func TestStatusConnsKeepsActiveRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const idle = 10 * time.Second
		conns := &statusConns{limit: 1, idle: idle}
		srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				time.Sleep(3 * idle)
			}
			_, _ = io.WriteString(w, "done")
		})}
		conns.install(srv)
		inner := make(fakeStatusListener, 1)
		go func() { _ = srv.Serve(conns.listen(inner)) }()
		client, server := net.Pipe()
		defer client.Close()
		inner <- &fakeStatusConn{Conn: server, from: "192.0.2.1:1"}
		answers := bufio.NewReader(client)
		for _, path := range []string{"/", "/slow"} {
			if _, err := io.WriteString(client, "POST "+path+" HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			resp, err := http.ReadResponse(answers, nil)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "done" {
				t.Fatalf("%s: body %q, err %v", path, body, err)
			}
			synctest.Wait()
			time.Sleep(idle - time.Second)
		}
		start := time.Now()
		if _, err := answers.ReadByte(); err != io.EOF || time.Since(start) != time.Second {
			t.Fatalf("read = %v after %v, want EOF after 1s", err, time.Since(start))
		}
		if len(conns.open) != 0 {
			t.Fatalf("%d connections still have a place", len(conns.open))
		}
		close(inner)
	})
}
