package gwclient

import (
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/zksecurity/baxter/internal/kube"
	"github.com/zksecurity/baxter/internal/localproxy"
)

func TestKubectlRelay(t *testing.T) {
	gw := startTestGateway(t, time.Now().UTC())
	env := func(cluster string) GetenvFunc {
		return gw.wrapperEnv(true, map[string]string{EnvKubeCluster: cluster})
	}
	var calls atomic.Int32
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if !strings.HasPrefix(r.URL.Path, kube.ProxyRoute) {
			next.ServeHTTP(w, r)
			return
		}
		calls.Add(1)
		if got := r.URL.EscapedPath(); got != kube.ProxyRoute+"prod/api/v1/pods/a%2Fb" {
			t.Errorf("unexpected Kubernetes path %q", got)
		}
		if r.ProtoMajor != 3 || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Error("wrong transport")
		}
		for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
			if r.Header.Get(name) != "" {
				t.Errorf("local %s left the relay", name)
			}
		}
		// Baxter has to see this one to refuse it.
		if r.Header.Get("Impersonate-User") != "admin" {
			t.Error("the relay hides an impersonation")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	start := func(cluster string) (*http.Client, string, string) {
		t.Helper()
		relay := testToolRelay(t)
		child, err := relay.PrepareKubectl(t.Context(), SessionOptions{Cwd: t.TempDir(), Getenv: env(cluster), Now: gw.Now},
			[]string{"KUBECONFIG=/caller", "HOME=/caller", EnvClientToken + "=x"})
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(child)
		if want := []string{"HOME=/caller", "KUBECACHEDIR=/dev/null", "KUBECONFIG=" + localproxy.ChildFilePath}; !slices.Equal(child, want) {
			t.Errorf("environment: %q", child)
		}
		files := relay.ChildFiles()
		if len(files) != 2 {
			t.Fatalf("%d files for the child", len(files))
		}
		if _, err := files[1].WriteAt([]byte("x"), 0); err == nil {
			t.Error("the configuration can be changed")
		}
		info, err := files[1].Stat()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(io.NewSectionReader(files[1], 0, info.Size()))
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Clusters []struct{ Cluster struct{ Server string } }
			Users    []struct{ User struct{ Token string } }
		}
		if err := yaml.Unmarshal(raw, &config); err != nil {
			t.Fatal(err)
		}
		return relayTestClient(t, relay), config.Clusters[0].Cluster.Server, config.Users[0].User.Token
	}
	do := func(client *http.Client, url, token string, header ...string) (int, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), "GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.Header.Set("Cookie", "a=b")
		r.Header.Set("Impersonate-User", "admin")
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	client, origin, token := start("")
	if status, body := do(client, origin+"/version", token); status != http.StatusBadRequest || !strings.Contains(body, EnvKubeCluster) {
		t.Errorf("without a cluster: HTTP %d %s", status, body)
	}
	client, origin, token = start("prod")
	for name, wrong := range map[string]string{"no token": "", "another token": "bxk8s_x"} {
		if status, _ := do(client, origin+"/version", wrong); status != http.StatusUnauthorized {
			t.Errorf("%s: HTTP %d", name, status)
		}
	}
	if status, body := do(client, origin+"/api/v1/namespaces/a/pods/b/exec", token, "Connection", "Upgrade", "Upgrade", "websocket"); status != http.StatusForbidden || !strings.Contains(body, "exec") {
		t.Errorf("an upgrade: HTTP %d %s", status, body)
	}
	if gw.requestHits.Load() != 0 || gw.enrollHits.Load() != 0 {
		t.Error("a refused local request reached Baxter")
	}
	if status, body := do(client, origin+"/api/v1/pods/a%2Fb", token); status != http.StatusNoContent {
		t.Errorf("HTTP %d %s", status, body)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("got %d Kubernetes requests, want 1", got)
	}
	var relay ToolRelay
	if _, err := relay.PrepareKubectl(t.Context(), SessionOptions{Getenv: env("../a")}, os.Environ()); err == nil || relay.Active() {
		t.Errorf("accepts a malformed cluster: %v", err)
	}
}

func TestKubectlConflict(t *testing.T) {
	for args, want := range map[string]string{
		"get pods -n web": "", "get pods --context prod": "--context", "--server=https://x get pods": "--server", "-s https://x get pods": "-s",
		"get pods --as=admin": "--as", "exec a -- curl -s --token x": "", "create rolebinding a --user=b": "", "get pods --show-labels --sort-by=x": "",
	} {
		if got := KubectlConflict(strings.Fields(args)); got != want {
			t.Errorf("%s: %q", args, got)
		}
	}
}
