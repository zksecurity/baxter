package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestHandshakeLimits(t *testing.T) {
	h := newHandshakes(16)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	addr := func(host string, verified bool) *quic.ClientInfo {
		return &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: net.ParseIP(host), Port: 1}, AddrVerified: verified}
	}
	fits := func(info *quic.ClientInfo, want int) {
		t.Helper()
		for i := range want + 1 {
			if _, err := h.start(ctx, info); (err == nil) != (i < want) {
				t.Fatalf("handshake %d of %d: %v", i+1, want, err)
			}
		}
	}
	if h.verify(nil) {
		t.Error("the first client has to prove its address")
	}
	fits(addr("192.0.2.1", true), 4)
	if !h.verify(nil) {
		t.Error("clients need not prove their address although there are many")
	}
	fits(addr("192.0.2.2", true), 4)
	fits(addr("192.0.2.1", false), 8) // up to all together
	cancel()
	for range 1000 {
		h.mu.Lock()
		open, left := h.open, len(h.address)
		h.mu.Unlock()
		if open == 0 && left == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Error("ended connections still count")
}

// Clients that never finish the handshake do not count for ever, and a
// finished one does not count at all.
func TestUnfinishedHandshakes(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert, _ := testSignedServerCert(t, nil, nil, key, nil)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := ListenQUIC(socket, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, http.NotFoundHandler(), nil, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go server.Serve()
	stall, release := make(chan struct{}, 12), make(chan struct{})
	dial := func(verify func(tls.ConnectionState) error) (*quic.Conn, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		return quic.DialAddr(ctx, socket.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}, VerifyConnection: verify}, nil)
	}
	results := make(chan error, 12)
	for range 12 {
		go func() {
			_, err := dial(func(tls.ConnectionState) error {
				stall <- struct{}{}
				<-release
				return errors.New("never finished")
			})
			results <- err
		}()
	}
	stalled := 0
	for range 12 {
		select {
		case <-stall:
			stalled++
		case <-results: // refused
		}
	}
	server.pending.mu.Lock()
	open := server.pending.open
	server.pending.mu.Unlock()
	if stalled == 12 || open > 8 {
		t.Errorf("%d of 12 handshakes were let in, %d open", stalled, open)
	}
	close(release)
	// If the packets that end a connection get lost, only the timeout frees its place.
	deadline := time.Now().Add(2 * DefaultHandshakeTimeout)
	for {
		c, err := dial(nil)
		if err == nil {
			_ = c.CloseWithError(0, "")
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no place after the others ended: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
