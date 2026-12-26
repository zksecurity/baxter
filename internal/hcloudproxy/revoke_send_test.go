package hcloudproxy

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

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

type statusNotifier struct {
	*httptest.ResponseRecorder
	answered func()
}

func (w statusNotifier) WriteHeader(status int) {
	w.ResponseRecorder.WriteHeader(status)
	w.answered()
}

// A grant is revoked after the last check of an upstream request, while the
// transport connects. The goroutines that watch the grants are held back until
// the request has reached Hetzner or the proxy has refused it.
func TestRevokeBeforeSendStopsRequest(t *testing.T) {
	read := credservice.PairInput{Permission: "hcloud:read", Target: "staging"}
	write := credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"}
	dns := credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"}
	const cert = `{"name":"c","type":"managed","domain_names":["www.example.com"],"labels":{"env":"dev"}}`
	for _, tc := range []struct {
		name               string
		grants             []credservice.PairInput
		revoke             int // index in grants
		method, path, body string
		before             int // upstream requests before the revoke
	}{
		{"read", []credservice.PairInput{read}, 0, http.MethodGet, "/servers", "", 0},
		{"pre-flight", []credservice.PairInput{write}, 0, http.MethodPut, "/servers/10", `{"name":"x"}`, 0},
		{"pre-flight, one of two grants", []credservice.PairInput{write, read}, 0, http.MethodPut, "/servers/10", `{"name":"x"}`, 0},
		{"write", []credservice.PairInput{write}, 0, http.MethodPut, "/servers/10", `{"name":"x"}`, 1},
		{"first of two grants", []credservice.PairInput{write, dns}, 0, http.MethodPost, "/certificates", cert, 1},
		{"second of two grants", []credservice.PairInput{write, dns}, 1, http.MethodPost, "/certificates", cert, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			identity := h.auth.admit(t)
			var sessionID string
			var grantIDs []string
			for _, pair := range tc.grants {
				res, err := approveAccess(h.svc, t.Context(), credservice.RequestAccessInput{
					Lifetime: "default", Identity: identity, Pairs: []credservice.PairInput{pair},
				})
				if err != nil {
					t.Fatal(err)
				}
				sessionID, grantIDs = res.SessionID, append(grantIDs, res.GrantID)
			}

			done := make(chan struct{})
			finish := sync.OnceFunc(func() { close(done) })
			defer finish()
			h.proxy.beforeGrantEnd = func() { <-done }
			tr, err := h.proxy.getTransport()
			if err != nil {
				t.Fatal(err)
			}
			tr.DisableKeepAlives = true // one connection for each request
			dial := tr.DialContext
			var dials atomic.Int32
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if int(dials.Add(1)) == tc.before+1 {
					if err := h.svc.RevokeGrant(t.Context(), sessionID, grantIDs[tc.revoke], "approver", nil); err != nil {
						t.Errorf("revoke: %v", err)
					}
					// Connect only after a cancelled request had the time to give up.
					select {
					case <-done:
					case <-time.After(2 * time.Second):
						// It did not: let it go on, without the watchers.
						time.AfterFunc(2*time.Second, finish)
					}
				}
				return dial(ctx, network, addr)
			}

			r := httptest.NewRequest(tc.method, "https://gateway.internal/hcloud/staging/v1"+tc.path, strings.NewReader(tc.body))
			r.Header.Set("Authorization", "Bearer "+h.auth.bind(identity, tc.grants[0]))
			w := statusNotifier{httptest.NewRecorder(), finish}
			withRouterBodyCap(h.proxy, enrolled.WithTLSPeer(h.proxy)).ServeHTTP(w, r)
			if got := len(h.api.requests()); int(dials.Load()) != tc.before+1 || got != tc.before || w.Code != http.StatusForbidden {
				t.Fatalf("%d connections, %d upstream requests, status %d %s; want %d requests before the revoke and none after",
					dials.Load(), got, w.Code, w.Body, tc.before)
			}
		})
	}
}
