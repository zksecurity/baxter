package tokenproxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

type resolverFunc func(context.Context, string) ([]net.IPAddr, error)

func (f resolverFunc) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return f(ctx, host)
}

type statusNotifier struct {
	*httptest.ResponseRecorder
	answered func()
}

func (w statusNotifier) WriteHeader(status int) {
	w.ResponseRecorder.WriteHeader(status)
	w.answered()
}

// The grant is revoked after the proxy's last check, while the transport
// connects. The goroutine that watches the grant is held back until the
// request has reached the upstream or the proxy has refused it.
func TestRevokeBeforeSendStopsRequest(t *testing.T) {
	var requests atomic.Int32
	done := make(chan struct{})
	finish := sync.OnceFunc(func() { close(done) })
	defer finish()
	_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
		finish()
	}))
	// A name, so that the transport asks the resolver.
	origin = strings.Replace(origin, "127.0.0.1", "api.example.com", 1)
	cfg := &config.Config{
		Instance:         "revoke-before-send",
		Lifetimes:        config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		CredentialGroups: map[string][]string{"api": {"token:use api"}},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
			"api":                    {None: true},
		},
		Secrets: map[string]secretpolicy.SecretConfig{"api": {
			Value: secret.New(reviewSecret), Destinations: []string{origin},
			DestinationCAs: map[string]string{origin: caPEM},
			Inject:         secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		}},
	}
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	auth := &fixtureAuthority{svc: svc}
	identity := auth.admit(t)
	grant, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
		{Permission: "token:use", Target: "api@" + origin, Lifetime: "1h"},
	}})
	if err != nil || !grant.GrantedImmediately {
		t.Fatalf("grant: %+v, %v", grant, err)
	}

	var revoked atomic.Bool
	h := NewHandler(auth, nil, WithClock(func() time.Time {
		// After the revoke only the watcher still asks for the time.
		if revoked.Load() {
			<-done
		}
		return time.Now()
	}), WithResolver(resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
		revoked.Store(true)
		if err := svc.RevokeGrant(t.Context(), grant.SessionID, grant.GrantID, "approver", nil); err != nil {
			t.Errorf("revoke: %v", err)
		}
		// Connect only after a cancelled request had the time to give up.
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}}, nil
	})))
	defer h.CloseIdleConnections()
	r := httptest.NewRequest(http.MethodPost, "/fwd/https/"+strings.TrimPrefix(origin, "https://")+"/", nil)
	r.Header.Set("Authorization", "Bearer "+auth.bind(identity, "api", origin))
	w := statusNotifier{httptest.NewRecorder(), finish}
	enrolled.WithTLSPeer(h).ServeHTTP(w, r)
	if !revoked.Load() || requests.Load() != 0 || w.Code != http.StatusForbidden {
		t.Fatalf("revoked %v, upstream requests %d, status %d; want a refusal without a request", revoked.Load(), requests.Load(), w.Code)
	}
}
