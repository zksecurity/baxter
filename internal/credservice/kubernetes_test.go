package credservice

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/kube"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

type kubeFixture struct {
	m       *Manager
	log     *lockedAuditBuffer
	id      Identity
	peer    *http.Request
	h       http.Handler
	calls   atomic.Int32
	watches chan struct{} // one for each watch that is open
	ended   chan struct{}
	mu      sync.Mutex
	tokens  []string
}

func newKubeFixture(t *testing.T, policy string) *kubeFixture {
	f := &kubeFixture{watches: make(chan struct{}, 1), ended: make(chan struct{}, 1)}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		f.mu.Lock()
		f.tokens = append(f.tokens, r.Header.Get("Authorization"))
		f.mu.Unlock()
		if r.Header.Get("Authorization") == "Bearer expired" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "internal detail")
			return
		}
		if r.URL.Query().Get("watch") != "" {
			_, _ = io.WriteString(w, "{\"type\":\"ADDED\"}\n")
			_ = http.NewResponseController(w).Flush()
			f.watches <- struct{}{}
			<-r.Context().Done()
			f.ended <- struct{}{}
			return
		}
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(api.Close)
	cfg := intentTestConfig(t, "https://model.invalid/v1/decisions")
	cfg.PolicyAgent = nil
	cfg.Kubernetes = kube.Config{Clusters: map[string]kube.ClusterConfig{"prod": {Origin: api.URL, Token: secret.New("first")}, "other": {Origin: api.URL, Token: secret.New("other")}}}
	awsTestPolicy(cfg, policy)
	f.m, f.log, _ = newIntentTestManager(t, cfg, http.DefaultClient, nil)
	f.peer, f.id = enrollTestPeer(t, f.m)
	transports := &kube.Transports{New: func(string) (*http.Transport, error) {
		return api.Client().Transport.(*http.Transport).Clone(), nil
	}}
	f.h = f.m.AgentHandler(map[string]AgentOperation{kube.ProxyRoute: f.m.KubernetesOperation(transports)})
	return f
}

func (f *kubeFixture) request(ctx context.Context, method, path, body string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, method, enrolled.Origin+kube.ProxyRoute+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.TLS = f.peer.TLS
	return r
}

func (f *kubeFixture) do(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	out := httptest.NewRecorder()
	f.h.ServeHTTP(out, f.request(t.Context(), method, path, body))
	return out.Code, out.Body.String()
}

func TestKubernetesOperation(t *testing.T) {
	f := newKubeFixture(t, `allow() :- request("k8s", "prod", "web", _, "pods").
allow() :- request("k8s", "prod", "web", "create", "secrets").`)
	const web = "prod/api/v1/namespaces/web/"
	for _, test := range []struct {
		method, path, body string
		status             int
		want               string
	}{
		{"GET", web + "pods", "", 200, "{}"},
		{"POST", web + "pods?dryRun=All", `{"kind":"Pod"}`, 200, "{}"},
		{"GET", "prod/api/v1/namespaces/other/pods", "", 403, `request(\"k8s\", \"prod\", \"other\", \"list\", \"pods\")`},
		{"GET", "prod/api/v1/pods", "", 403, `k8s.cluster`},
		{"GET", "prod/version", "", 403, `k8s.discovery`},
		{"GET", "other/api/v1/namespaces/web/pods", "", 403, "denied"},
		{"GET", "missing/api/v1/namespaces/web/pods", "", 403, "denied"},
		{"GET", "-/api/v1/namespaces/web/pods", "", 400, "BX_KUBE_CLUSTER"},
		{"GET", "prod", "", 400, "BX_KUBE_CLUSTER"},
		{"POST", web + "pods/a/exec", "{}", 403, "exec"},
		{"POST", web + "secrets", `{"type":"kubernetes.io/service-account-token"}`, 403, "credentials"},
		{"POST", web + "pods", strings.Repeat(" ", kube.MaxBody+1), 413, "3 MiB"},
		{"GET", web + "pods", "body", 400, "body"},
	} {
		before := f.calls.Load()
		status, body := f.do(t, test.method, test.path, test.body)
		if status != test.status || !strings.Contains(body, test.want) || (f.calls.Load() != before) != (status == 200) {
			t.Errorf("%s %s: HTTP %d %s", test.method, test.path, status, body)
		}
		if status != 200 && !strings.Contains(body, `"kind":"Status"`) {
			t.Errorf("%s %s: not in the shape of Kubernetes: %s", test.method, test.path, body)
		}
	}
	for _, want := range []string{`"namespace":"web"`, `"verb":"list"`, `"reason":"unsupported_operation"`, `"reason":"access_denied"`} {
		if log := f.log.String(); !strings.Contains(strings.ReplaceAll(log, " ", ""), want) || strings.Contains(log, "first") {
			t.Errorf("the log lacks %s, or has the token", want)
		}
	}
}

// A watch ends with the approval behind it, and with the credential it uses.
func TestKubernetesWatchEnds(t *testing.T) {
	for _, how := range []string{"revoke", "new token", "new token of another cluster"} {
		t.Run(how, func(t *testing.T) {
			f := newKubeFixture(t, `approval() :- request("k8s", "prod").`)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			pending := propose(t, f.m, f.id, `allow() :- request("k8s", "prod", "web", "watch", "pods").`)
			view, err := f.m.ApprovePageView(ctx, pending.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			intent := approveIntentForTest(t, f.m, pending.RequestID, "alice").IntentID
			// A real server, as the test needs the events while the response is open.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r = r.Clone(r.Context())
				r.TLS = f.peer.TLS
				f.h.ServeHTTP(w, r)
			}))
			defer srv.Close()
			r, err := http.NewRequestWithContext(ctx, "GET", srv.URL+kube.ProxyRoute+"prod/api/v1/namespaces/web/pods?watch=true", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			lines := bufio.NewReader(resp.Body)
			if line, err := lines.ReadString('\n'); err != nil || !strings.Contains(line, "ADDED") {
				t.Fatalf("HTTP %d: %q, %v", resp.StatusCode, line, err)
			}
			<-f.watches
			if how == "revoke" {
				if err := f.m.RevokeIntent(ctx, view.SessionID, intent, "alice", nil); err != nil {
					t.Fatal(err)
				}
			} else {
				next := *f.m.Config()
				next.Kubernetes = kube.Config{Clusters: map[string]kube.ClusterConfig{}}
				for name, cluster := range f.m.Config().Kubernetes.Clusters {
					if name == map[string]string{"new token": "prod", "new token of another cluster": "other"}[how] {
						cluster.Token = secret.New("second")
					}
					next.Kubernetes.Clusters[name] = cluster
				}
				if err := f.m.applyConfig(f.id.core, &next, nil); err != nil {
					t.Fatal(err)
				}
			}
			if how == "new token of another cluster" {
				select {
				case <-f.ended:
					t.Error("a change of another cluster ended the watch")
				case <-time.After(300 * time.Millisecond):
				}
				return
			}
			if _, err := lines.ReadString('\n'); err == nil || err == io.EOF {
				t.Errorf("the agent takes it for the end of the watch: %v", err)
			}
			select {
			case <-f.ended:
			case <-ctx.Done():
				t.Fatal("the watch in the cluster goes on")
			}
			if how != "revoke" {
				return
			}
			if status, _ := f.do(t, "GET", "prod/api/v1/namespaces/web/pods?watch=true", ""); status != http.StatusForbidden {
				t.Errorf("HTTP %d after the approval ended", status)
			}
		})
	}
}

// kubectl would ask for a login if it saw the 401, and the agent has none.
func TestKubernetesCredentialRefused(t *testing.T) {
	f := newKubeFixture(t, `allow() :- request("k8s").`)
	next := *f.m.Config()
	cluster := next.Kubernetes.Clusters["prod"]
	cluster.Token = secret.New("expired")
	next.Kubernetes = kube.Config{Clusters: map[string]kube.ClusterConfig{"prod": cluster}}
	if err := f.m.applyConfig(f.id.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if status, body := f.do(t, "GET", "prod/api/v1/namespaces/web/pods", ""); status != http.StatusBadGateway || strings.Contains(body, "internal detail") || !strings.Contains(body, "operator") {
		t.Errorf("HTTP %d: %s", status, body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.tokens) != 1 || f.tokens[0] != "Bearer expired" {
		t.Error("the request did not use the new credential")
	}
}
