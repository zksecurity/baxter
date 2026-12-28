package sshgw_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/sshgw"
	"github.com/zksecurity/baxter/internal/sshwire"
	"github.com/zksecurity/baxter/internal/testfixture/quictest"
)

// heldWatchAuth gives out results whose Done channel never closes: the
// goroutine that watches it does not learn of a revoke.
type heldWatchAuth struct{ *credservice.Manager }

func (a heldWatchAuth) AuthorizeSession(ctx context.Context, id string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	res, err := a.Manager.AuthorizeSession(ctx, id, pair)
	if err != nil {
		return nil, err
	}
	held := *res
	held.Done = make(chan struct{})
	return &held, nil
}

// lateClose is a connection whose Close has no effect before the test ends,
// as if the goroutine that closes it after a revoke had not run yet.
type lateClose struct{ net.Conn }

func (lateClose) Close() error { return nil }

// The grant is revoked after its last check, while Baxter connects to the box or
// has connected and is about to send the command.
func TestRevokeBeforeSendStopsBoxCommand(t *testing.T) {
	for _, connected := range []bool{false, true} {
		t.Run(fmt.Sprintf("connected=%t", connected), func(t *testing.T) { testRevokeBeforeSend(t, connected) })
	}
}

func testRevokeBeforeSend(t *testing.T, connected bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	env := newConcEnv(t)
	cert, sessionID := allowBox(t, env.svc, "exec")
	pair := sshPairForTest()
	pair.Permission = "ssh:" + concBox + ":" + concAccount + ":exec"
	auth, err := env.svc.AuthorizeSession(credservice.WithCommand(ctx, "cat"), sessionID, pair)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := sshgw.NewRelay(sshgw.Config{}, heldWatchAuth{env.svc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	revoke := func() {
		if err := env.svc.RevokeGrant(t.Context(), sessionID, auth.GrantID, "approver-1", nil); err != nil {
			t.Errorf("revoke: %v", err)
		}
	}
	if connected {
		env.target.beforeSession = sync.OnceFunc(revoke)
	}
	dials := make(chan struct{}, 4)
	relay.SetDialContextForTest(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials <- struct{}{}
		if connected {
			conn, err := new(net.Dialer).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			t.Cleanup(func() { _ = conn.Close() })
			return lateClose{conn}, nil
		}
		revoke()
		if ctx.Err() == nil {
			t.Error("the revoke returned before the connection attempt was cancelled")
		}
		// A dialer that has already connected does not look at ctx.
		return new(net.Dialer).DialContext(context.WithoutCancel(ctx), network, addr)
	})
	ch, err := quictest.SSH(t, env.svc.AgentTLSOptions(), relay.ServeQUIC)(ctx, cert, sshwire.Open{
		Operation: "exec", Box: concBox, Account: concAccount, Command: "cat",
	})
	// The revoke ends the connection, maybe even before the client has opened it.
	var stderr bytes.Buffer
	var result any
	if err == nil {
		defer ch.Close()
		_ = ch.Data.Close()
		result, err = ch.Receive(nil, &stderr, nil)
	}
	if len(dials) != 1 || env.target.commands.Load() != 0 {
		t.Fatalf("%d connections, %d commands on the box; want no command after the revoke", len(dials), env.target.commands.Load())
	}
	if err == nil {
		t.Fatalf("got %v, %q; want the connection to end", result, stderr.String())
	}
}
