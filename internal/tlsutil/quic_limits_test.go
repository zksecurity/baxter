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
		testAnonymousConnections(t, connLimits{enrolled: 4, anonymous: 9, perAddress: 2}, 2)
	})
	t.Run("all addresses", func(t *testing.T) {
		testAnonymousConnections(t, connLimits{enrolled: 4, anonymous: 3, perAddress: 9}, 3)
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
		Name: "agent", PublicKey: priv.PublicKey(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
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
	for i := range limits.enrolled {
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
	for _, c := range anonymous {
		select {
		case <-c.Context().Done():
		case <-ctx.Done():
			t.Fatal("anonymous connection outlived its limit")
		}
	}
	for {
		server.mu.Lock()
		active, left := len(server.active), len(server.anonymous)
		server.mu.Unlock()
		if left == 0 {
			if active != limits.enrolled {
				t.Fatalf("%d connections open, want those of the %d enrolled agents", active, limits.enrolled)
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
		if got := addressGroup(net.UDPAddrFromAddrPort(netip.MustParseAddrPort(in))); got.String() != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if l := newConnLimits(DefaultMaxAgentConnections); l != (connLimits{512, 128, 32}) {
		t.Errorf("default limits: %+v", l)
	}
}
