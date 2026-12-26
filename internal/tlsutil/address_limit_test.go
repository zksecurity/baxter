package tlsutil

import (
	"net"
	"net/netip"
	"slices"
	"testing"
)

type fakeConn struct {
	net.Conn
	from   string
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.from))
}

func (c *fakeConn) Close() error {
	c.closed = true
	return nil
}

type fakeListener struct {
	net.Listener
	conns []*fakeConn
}

func (l *fakeListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, net.ErrClosed
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}

func TestLimitPerAddress(t *testing.T) {
	inner := &fakeListener{}
	var refused []string
	ln := LimitPerAddress(inner, 2, func(from netip.Prefix) { refused = append(refused, from.String()) })
	// accept offers one connection and returns it, or nil when refused.
	accept := func(from string) net.Conn {
		t.Helper()
		offered := &fakeConn{from: from}
		inner.conns = append(inner.conns, offered)
		c, err := ln.Accept()
		if (err != nil) != offered.closed {
			t.Fatalf("%s: err = %v, closed = %v", from, err, offered.closed)
		}
		return c
	}
	admit := func(from string) net.Conn {
		t.Helper()
		c := accept(from)
		if c == nil {
			t.Fatalf("%s was refused", from)
		}
		return c
	}

	first := admit("192.0.2.1:1")
	admit("[::ffff:192.0.2.1]:2")
	if accept("192.0.2.1:3") != nil {
		t.Fatal("third connection of one address was accepted")
	}
	admit("192.0.2.2:1")

	admit("[2001:db8::1]:1")
	admit("[2001:db8::2]:1")
	if accept("[2001:db8::3]:1") != nil {
		t.Fatal("third connection of one /64 was accepted")
	}
	admit("[2001:db8:0:1::1]:1")

	// Closing twice frees one place only.
	_ = first.Close()
	_ = first.Close()
	admit("192.0.2.1:4")
	if accept("192.0.2.1:5") != nil {
		t.Fatal("closing a connection twice freed two places")
	}
	if want := []string{"192.0.2.1/32", "2001:db8::/64", "192.0.2.1/32"}; !slices.Equal(refused, want) {
		t.Fatalf("refused = %v, want %v", refused, want)
	}
}
