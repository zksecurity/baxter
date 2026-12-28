package credservice

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/gwcompat"
)

func openTestStream(t *testing.T, id Identity) (*SSHSession, error) {
	t.Helper()
	s, err := id.openStream(t.Context())
	if err == nil {
		t.Cleanup(s.Close)
	}
	return s, err
}

func TestSSHStreamAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, err := newTestManager(t, concConfig(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		a, _ := enrollTestPeer(t, m)
		b, _ := enrollTestPeer(t, m)
		if _, err := m.OpenSSH(t.Context(), nil, gwcompat.Minimum); err == nil {
			t.Fatal("missing peer accepted")
		}
		if _, err := m.OpenSSH(t.Context(), a.TLS, "v0.1.0"); !errors.Is(err, gwcompat.ErrUpgradeRequired) {
			t.Fatalf("old version: %v", err)
		}
		open := func(ctx context.Context, state *tls.ConnectionState) *SSHSession {
			t.Helper()
			s, err := m.OpenSSH(ctx, state, gwcompat.Minimum)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			return s
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first, parallel, other := open(ctx, a.TLS), open(t.Context(), a.TLS), open(t.Context(), b.TLS)
		if first.SessionID != parallel.SessionID || first.SessionID == other.SessionID {
			t.Fatal("incorrect session ownership")
		}
		cancel()
		synctest.Wait()
		if first.Context.Err() == nil || parallel.Context.Err() != nil {
			t.Fatal("client cancellation affected another stream")
		}
		first.Close()
		first.Close()
		if _, ok := m.SessionLive(parallel.SessionID); !ok {
			t.Fatal("parallel stream lost its authority")
		}
		if err := m.RevokeSession(t.Context(), parallel.SessionID, concApprover, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if parallel.Context.Err() == nil || other.Context.Err() != nil {
			t.Fatal("revoke did not cancel just the selected identity")
		}
		replacement := open(t.Context(), a.TLS)
		parallel.Close()
		if _, ok := m.SessionLive(replacement.SessionID); !ok {
			t.Fatal("release of old stream deleted replacement")
		}
		replacement.Close()
		if _, ok := m.SessionLive(replacement.SessionID); ok {
			t.Fatal("empty session survived final release")
		}
		time.Sleep(time.Until(b.TLS.PeerCertificates[0].NotAfter))
		synctest.Wait()
		if other.Context.Err() == nil {
			t.Fatal("stream survived leaf expiration")
		}
	})
}

// A key that was replaced starts nothing more, also on a stream it opened
// before. Operations that already started go on.
func TestSSHStreamStartNeedsCurrentKey(t *testing.T) {
	m := newConcManager(t, testConfig())
	client, identity := enrollTestPeer(t, m)
	held := timingRequest(t, m, identity, "365d", nil)
	approveRequest(t, m, held.RequestID)
	pair := timingPair(t)
	open := func(r *http.Request) *SSHSession {
		t.Helper()
		s, err := m.OpenSSH(t.Context(), r.TLS, gwcompat.Minimum)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	running, waiting := open(client), open(client)
	if _, err := m.AuthorizeSession(running.Context, running.SessionID, pair); err != nil {
		t.Fatal(err)
	}
	next := stageReplacement(t, m, client, identity)
	staged := open(client)
	if _, err := m.AuthorizeSession(staged.Context, staged.SessionID, pair); err != nil {
		t.Fatalf("the old key ended before its replacement was used: %v", err)
	}
	if _, err := m.Admit(next); err != nil {
		t.Fatal(err)
	}

	for _, ctx := range []context.Context{waiting.Context, WithoutGrantActivity(waiting.Context)} {
		if _, err := m.AuthorizeSession(ctx, waiting.SessionID, pair); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("operation start with a retired key: %v", err)
		}
	}
	if _, err := m.AuthorizeGitPush(waiting.Context, waiting.SessionID, "example", "test-repo"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("push start with a retired key: %v", err)
	}
	for _, ctx := range []context.Context{running.Context, WithoutGrantActivity(running.Context)} {
		if _, err := m.AuthorizeSession(ctx, running.SessionID, pair); err != nil {
			t.Fatalf("a running operation lost its access: %v", err)
		}
	}
	if running.Context.Err() != nil {
		t.Fatal("a running operation ended with the key change")
	}
	current := open(next)
	if _, err := m.AuthorizeSession(current.Context, current.SessionID, pair); err != nil {
		t.Fatalf("operation start with the current key: %v", err)
	}
}

func TestSSHStreamKeyRetiredDuringDecision(t *testing.T) {
	deciding, decide := make(chan struct{}, 1), make(chan struct{})
	srv, _ := newFakeDeciderServer(t, func(r *http.Request, _ []byte) (int, string) {
		deciding <- struct{}{}
		select {
		case <-decide:
		case <-r.Context().Done():
		}
		return http.StatusOK, policyResponse("read acme/app", `allow() :- request("git.fetch","github.com/acme/app").`)
	})
	cfg := intentTestConfig(t, srv.URL+"/v1/responses")
	testPolicy(cfg, `auto() :- request("git.fetch","github.com/acme/app").`)
	m, _, _ := newIntentTestManager(t, cfg, srv.Client(), nil)
	client, identity := enrollTestPeer(t, m)
	created, err := m.CreateIntent(t.Context(), identity, CreateIntentInput{Text: "read acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")
	stream, err := m.OpenSSH(t.Context(), client.TLS, gwcompat.Minimum)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	pair, err := grants.ParsePair("github:contents:read", "acme/app", nil)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := m.AuthorizeSession(stream.Context, stream.SessionID, pair)
		result <- err
	}()
	select {
	case <-deciding:
	case err := <-result:
		t.Fatalf("no decision was asked for: %v", err)
	}
	if _, err := m.Admit(stageReplacement(t, m, client, identity)); err != nil {
		t.Fatal(err)
	}
	close(decide)
	if err := <-result; !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("operation start after the key was retired: %v", err)
	}
	m.core.mu.Lock()
	defer m.core.mu.Unlock()
	if s := m.core.sessionsByID[stream.SessionID]; s == nil || s.grantCount() != 0 {
		t.Error("the refused operation left a grant")
	}
}
