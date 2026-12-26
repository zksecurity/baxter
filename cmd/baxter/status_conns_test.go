package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/idp"
)

// TestStatusPageAddressCannotTakeAllConnections opens as many connections as
// the owner UI accepts from one address. An owner at another one gets in.
func TestStatusPageAddressCannotTakeAllConnections(t *testing.T) {
	f := startReloadFixture(t, false)
	for range 200 {
		c, err := net.DialTimeout("tcp", f.gateway.statusAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	owner := newStatusHTTPClient(t, f.caPEM)
	defer owner.CloseIdleConnections()
	owner.Timeout = 3 * time.Second
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	if probe, err := net.ListenTCP("tcp", dialer.LocalAddr.(*net.TCPAddr)); err != nil {
		t.Skipf("no second loopback address: %v", err)
	} else {
		_ = probe.Close()
	}
	owner.Transport.(*http.Transport).DialContext = dialer.DialContext
	resp, err := owner.Get("https://" + f.gateway.statusAddr + "/login")
	if err != nil {
		t.Fatalf("owner at another address: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d, want 200", resp.StatusCode)
	}
}

func TestStatusPageConnectionsPerAddressFromConfig(t *testing.T) {
	f := startReloadFixture(t, false, func(_ *gatewayOptions, plain *string) {
		*plain = string(withUISession("  max-connections-per-address: 2\n")([]byte(*plain)))
	})
	tlsCfg := newStatusHTTPClient(t, f.caPEM).Transport.(*http.Transport).TLSClientConfig
	dial := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", f.gateway.statusAddr, tlsCfg)
	}
	for range 2 {
		c, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	if c, err := dial(); err == nil {
		_ = c.Close()
		t.Fatal("third connection was accepted with max-connections-per-address: 2")
	}
	changed := strings.Replace(f.plaintext, "max-connections-per-address: 2", "max-connections-per-address: 3", 1)
	expectReloadError(t, f.gateway, f.encrypted(t, changed), "status-page configuration change requires restart")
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
	const idle = 200 * time.Millisecond
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(3 * idle)
		}
		_, _ = io.WriteString(w, "done")
	})}
	conns := newStatusConns(idle)
	conns.install(srv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	for _, path := range []string{"/", "/slow"} {
		reused := false
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != "done" || reused != (path == "/slow") {
			t.Fatalf("%s: body %q, err %v, reused %v", path, body, err, reused)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		conns.mu.Lock()
		n := len(conns.conns)
		conns.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections still tracked after the idle timeout", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
