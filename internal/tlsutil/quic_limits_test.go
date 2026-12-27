package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/zksecurity/baxter/internal/agentpki"
)

// One address and all of them together have separate limits.
func TestAnonymousConnections(t *testing.T) {
	t.Run("one address", func(t *testing.T) {
		testAnonymousConnections(t, connLimits{enrolled: 9, perAgent: 4, anonymous: 9, perAddress: 2}, 2)
	})
	t.Run("all addresses", func(t *testing.T) {
		testAnonymousConnections(t, connLimits{enrolled: 9, perAgent: 4, anonymous: 3, perAddress: 9}, 3)
	})
}

func testAnonymousConnections(t *testing.T, limits connLimits, fit int) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	now := time.Now().UTC()
	ca, err := agentpki.GenerateCA("Baxter test", now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	_, cert, err := agentpki.IssueLeaf(ca, agentpki.LeafParams{
		Name: "agent", PublicKey: priv.PublicKey(), NotBefore: now.Add(-time.Minute), NotAfter: now.Truncate(time.Second).Add(6 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pair, pem := testSignedServerCert(t, nil, nil, key, nil)
	pins, err := ParsePinnedServerCerts(pem)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	cfg, err := AgentServerConfig(pair, AgentTLSOptions{ClientCAs: func() *x509.CertPool { return pool }})
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := ListenQUIC(socket, cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.limits, server.anonymousLifetime = limits, 2*time.Second
	go server.Serve()
	origin, err := CanonicalizeOrigin("https://" + socket.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	var anonymous []*quic.Conn
	for range fit + 1 {
		tc, err := PinnedGatewayTLSConfig(origin, pins, PinnedTLSOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tc.NextProtos = []string{http3.NextProtoH3}
		c, err := quic.DialAddr(ctx, origin.DialAddr(), tc, &quic.Config{KeepAlivePeriod: 100 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		anonymous = append(anonymous, c)
	}
	// The last one is past the limit, and enrolled agents still get in.
	select {
	case <-anonymous[fit].Context().Done():
	case <-time.After(time.Second):
		t.Fatal("connection past the limit stayed open")
	}
	for i, c := range anonymous[:fit] {
		if c.Context().Err() != nil {
			t.Fatalf("connection %d is within the limit and was closed", i)
		}
	}
	// The agent renews its key each time. That gives it no more connections.
	renew := func() {
		priv, _ = mldsa.GenerateKey(mldsa.MLDSA65())
		if _, cert, err = agentpki.IssueLeaf(ca, agentpki.LeafParams{
			Name: "agent", PublicKey: priv.PublicKey(), NotBefore: now.Add(-time.Minute), NotAfter: cert.NotAfter,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range limits.perAgent {
		renew()
		client, err := NewPinnedHTTP3Client(origin, pins, PinnedHTTPClientOptions{
			ClientCert: &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: priv, Leaf: cert},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		resp, err := client.Get(origin.Canonical)
		if err != nil {
			t.Fatalf("enrolled agent %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	renew()
	if client, err := NewPinnedHTTP3Client(origin, pins, PinnedHTTPClientOptions{
		ClientCert: &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: priv, Leaf: cert}, RequestTimeout: time.Second,
	}); err != nil {
		t.Fatal(err)
	} else if resp, err := client.Get(origin.Canonical); err == nil {
		resp.Body.Close()
		t.Error("one agent got more connections than its limit")
	} else if !TooManyConnections(err) {
		t.Errorf("the client does not know why: %v", err)
	}
	for _, c := range anonymous {
		select {
		case <-c.Context().Done():
		case <-ctx.Done():
			t.Fatal("anonymous connection outlived its limit")
		}
	}
	seen := false
	for {
		server.mu.Lock()
		active, left, agents := len(server.active), len(server.anonymous), len(server.agents)
		server.mu.Unlock()
		if left == 0 && !seen {
			if active != limits.perAgent {
				t.Fatalf("%d connections open, want the %d of the enrolled agent", active, limits.perAgent)
			}
			seen = true
		}
		if active == 0 { // they end with the certificate
			if time.Now().Before(cert.NotAfter) || agents != 0 {
				t.Errorf("connections of the agent ended before its certificate, %d counted", agents)
			}
			return
		}
		if ctx.Err() != nil {
			t.Fatal("places of anonymous connections were not released")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAddressGroup(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7:1":           "192.0.2.7/32",
		"[::ffff:192.0.2.7]:1":  "192.0.2.7/32",
		"[2001:db8:1:2:3::4]:1": "2001:db8:1:2::/64",
		"[fe80::1%eth0]:1":      "fe80::/64",
	} {
		if got := AddressGroup(net.UDPAddrFromAddrPort(netip.MustParseAddrPort(in))); got.String() != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if l := newConnLimits(DefaultMaxAgentConnections); l != (connLimits{512, 128, 128, 32}) {
		t.Errorf("default limits: %+v", l)
	}
}
