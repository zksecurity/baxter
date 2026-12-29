//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/kube"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

const kubeToken = "fixture-cluster-token"

// fakeCluster is an API server with a few resources and no logic of its own.
type fakeCluster struct {
	*httptest.Server
	mu      sync.Mutex
	objects map[string]map[string]any // by path
	calls   []string
	watched chan struct{} // closed once a watch has sent its first event
	ended   chan struct{} // closed once that watch is canceled
}

func newFakeCluster(t *testing.T) *fakeCluster {
	object := func(kind, api, namespace, name string) map[string]any {
		meta := map[string]any{"name": name, "uid": "u-" + name, "resourceVersion": "1", "creationTimestamp": "2026-01-03T08:00:00Z"}
		if namespace != "" {
			meta["namespace"] = namespace
		}
		return map[string]any{"kind": kind, "apiVersion": api, "metadata": meta}
	}
	f := &fakeCluster{watched: make(chan struct{}), ended: make(chan struct{}), objects: map[string]map[string]any{
		"/api/v1/namespaces/web":                            object("Namespace", "v1", "", "web"),
		"/api/v1/nodes/node-1":                              object("Node", "v1", "", "node-1"),
		"/api/v1/namespaces/web/pods/api-1":                 object("Pod", "v1", "web", "api-1"),
		"/api/v1/namespaces/vault/pods/vault-0":             object("Pod", "v1", "vault", "vault-0"),
		"/api/v1/namespaces/web/secrets/db":                 object("Secret", "v1", "web", "db"),
		"/api/v1/namespaces/web/configmaps/old":             object("ConfigMap", "v1", "web", "old"),
		"/apis/apps/v1/namespaces/web/deployments/api":      object("Deployment", "apps/v1", "web", "api"),
		"/apis/rbac.authorization.k8s.io/v1/clusterroles/x": object("ClusterRole", "rbac.authorization.k8s.io/v1", "", "x"),
	}}
	f.objects["/api/v1/namespaces/web/pods/api-1"]["spec"] = map[string]any{"containers": []any{map[string]any{"name": "main", "image": "example"}}}
	f.objects["/api/v1/namespaces/web/pods/api-1"]["status"] = map[string]any{"phase": "Running"}
	f.objects["/apis/apps/v1/namespaces/web/deployments/api"]["spec"] = map[string]any{"replicas": 1, "selector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
		"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "api"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "main", "image": "example"}}}}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeCluster) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeCluster) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if got := r.Header.Values("Authorization"); len(got) != 1 || got[0] != "Bearer "+kubeToken {
		t.Errorf("the cluster got %d credentials that are not Baxter's", len(got))
	}
	for name := range r.Header {
		if !slices.Contains([]string{"Authorization", "User-Agent", "Accept", "Accept-Encoding", "Content-Type", "Content-Length", "If-None-Match"}, name) {
			t.Errorf("the cluster got the header %s", name)
		}
	}
	if agent := r.Header.Get("User-Agent"); !strings.HasPrefix(agent, "baxter/") {
		t.Errorf("the cluster got the client name %q", agent)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	send := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "internal=1")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	type obj = map[string]any
	resource := func(name, kind string, namespaced bool, short ...string) obj {
		return obj{"name": name, "singularName": strings.ToLower(kind), "kind": kind, "namespaced": namespaced, "shortNames": short,
			"verbs": []string{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}}
	}
	path := r.URL.Path
	switch path {
	case "/version":
		send(200, obj{"major": "1", "minor": "35", "gitVersion": "v1.35.0"})
		return
	case "/api":
		send(200, obj{"kind": "APIVersions", "versions": []string{"v1"}})
		return
	case "/apis":
		if !strings.Contains(r.Header.Get("Accept"), "apidiscovery.k8s.io") {
			t.Error("the cluster cannot see that kubectl supports aggregated discovery")
		}
		group := func(name string) obj {
			v := obj{"groupVersion": name + "/v1", "version": "v1"}
			return obj{"name": name, "versions": []obj{v}, "preferredVersion": v}
		}
		send(200, obj{"kind": "APIGroupList", "apiVersion": "v1", "groups": []obj{group("apps"), group("rbac.authorization.k8s.io")}})
		return
	case "/api/v1":
		send(200, obj{"kind": "APIResourceList", "groupVersion": "v1", "resources": []obj{
			resource("pods", "Pod", true, "po"), resource("pods/log", "Pod", true), resource("pods/exec", "PodExecOptions", true), resource("secrets", "Secret", true), resource("configmaps", "ConfigMap", true, "cm"),
			resource("serviceaccounts", "ServiceAccount", true, "sa"), resource("nodes", "Node", false, "no"), resource("namespaces", "Namespace", false, "ns")}})
		return
	case "/apis/apps/v1":
		scale := resource("deployments/scale", "Scale", true)
		scale["group"], scale["version"] = "autoscaling", "v1"
		send(200, obj{"kind": "APIResourceList", "groupVersion": "apps/v1", "resources": []obj{resource("deployments", "Deployment", true, "deploy"), scale}})
		return
	case "/apis/rbac.authorization.k8s.io/v1":
		send(200, obj{"kind": "APIResourceList", "groupVersion": "rbac.authorization.k8s.io/v1", "resources": []obj{
			resource("clusterroles", "ClusterRole", false), resource("rolebindings", "RoleBinding", true)}})
		return
	case "/api/v1/namespaces/web/pods/api-1/log":
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "started\n")
		return
	case "/api/v1/namespaces/web/pods/moved":
		http.Redirect(w, r, "/api/v1/namespaces/vault/pods/vault-0", http.StatusTemporaryRedirect)
		return
	}
	notFound := func() {
		send(404, obj{"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": "not found in the fixture", "reason": "NotFound", "code": 404})
	}
	if strings.HasPrefix(path, "/openapi/") {
		notFound()
		return
	}
	if whole, ok := strings.CutSuffix(path, "/scale"); ok && f.objects[whole] != nil {
		spec := f.objects[whole]["spec"].(obj)
		if r.Method == http.MethodPatch {
			var change struct{ Spec struct{ Replicas int } }
			if err := json.NewDecoder(r.Body).Decode(&change); err != nil {
				t.Error(err)
			}
			spec["replicas"] = change.Spec.Replicas
		}
		send(200, obj{"kind": "Scale", "apiVersion": "autoscaling/v1", "metadata": f.objects[whole]["metadata"], "spec": obj{"replicas": spec["replicas"]}})
		return
	}
	if found := f.objects[path]; found != nil || r.Method == http.MethodPatch {
		switch r.Method {
		case http.MethodGet:
			send(200, found)
		case http.MethodDelete:
			delete(f.objects, path)
			send(200, found)
		case http.MethodPatch:
			var change map[string]any
			if err := json.NewDecoder(r.Body).Decode(&change); err != nil {
				t.Error(err)
			}
			status := 200
			if found == nil {
				found, status = change, 201
				f.objects[path] = found
			}
			if data, ok := change["data"]; ok {
				found["data"] = data
			}
			send(status, found)
		default:
			t.Errorf("unexpected %s %s", r.Method, path)
		}
		return
	}
	if r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/vnd.kubernetes.protobuf" {
		if body, err := io.ReadAll(r.Body); err != nil || !bytes.HasPrefix(body, []byte("k8s\x00")) {
			t.Error("the protobuf body changed")
		}
		send(201, obj{"kind": map[string]string{"configmaps": "ConfigMap", "secrets": "Secret"}[filepath.Base(path)], "apiVersion": "v1", "metadata": obj{"name": "made", "namespace": "web"}})
		return
	}
	if r.Method == http.MethodPost {
		var created map[string]any
		if err := json.NewDecoder(r.Body).Decode(&created); err != nil {
			t.Error(err)
			return
		}
		f.objects[path+"/"+created["metadata"].(obj)["name"].(string)] = created
		send(201, created)
		return
	}
	// A list, of one namespace or of all.
	parts := strings.Split(path, "/")
	kind := parts[len(parts)-1]
	var items []any
	for _, at := range slices.Sorted(func(yield func(string) bool) {
		for at := range f.objects {
			if !yield(at) {
				return
			}
		}
	}) {
		dir, name := filepath.Split(at)
		dir = strings.TrimSuffix(dir, "/")
		selected := r.URL.Query().Get("fieldSelector")
		if (dir == path || !strings.Contains(path, "/namespaces/") && strings.HasSuffix(dir, "/"+kind)) && (selected == "" || selected == "metadata.name="+name) {
			items = append(items, f.objects[at])
		}
	}
	if r.URL.Query().Get("watch") == "true" {
		w.Header().Set("Content-Type", "application/json")
		for _, item := range items {
			_ = json.NewEncoder(w).Encode(obj{"type": "ADDED", "object": item})
		}
		_ = http.NewResponseController(w).Flush()
		close(f.watched)
		f.mu.Unlock()
		<-r.Context().Done()
		f.mu.Lock()
		close(f.ended)
		return
	}
	if len(items) == 0 && kind != "pods" && kind != "configmaps" {
		notFound()
		return
	}
	send(200, obj{"kind": "List", "apiVersion": "v1", "metadata": obj{"resourceVersion": "1"}, "items": items})
}

func nativeKubectl(t *testing.T) string {
	t.Helper()
	path := os.Getenv("GW_KUBECTL")
	if path == "" {
		var err error
		if path, err = exec.LookPath("kubectl"); err != nil {
			t.Skip("needs kubectl on PATH or in GW_KUBECTL")
		}
	}
	if path, err := filepath.EvalSymlinks(path); err == nil && filepath.Base(path) != "bx" {
		return path
	}
	t.Skip("the kubectl on PATH is a link to bx: set GW_KUBECTL to the native one")
	return ""
}

// TestIntegrationKubectl runs the real kubectl, bx, HTTP/3 and Baxter against a fake API server.
func TestIntegrationKubectl(t *testing.T) {
	native := nativeKubectl(t)
	cluster := newFakeCluster(t)
	root := t.TempDir()
	gw := buildRunGW(t, root)
	bin, links, work, home := filepath.Join(root, "bin"), filepath.Join(root, "links"), filepath.Join(root, "work"), filepath.Join(root, "home")
	for _, dir := range []string{bin, links, work, home} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{filepath.Join(bin, "kubectl"): native, filepath.Join(links, "kubectl"): gw} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	f := newConfiguredBearerFixture(t, time.Hour, func(cfg *config.Config) {
		cfg.Kubernetes = kube.Config{Clusters: map[string]kube.ClusterConfig{
			"staging": {Origin: cluster.URL, Token: secret.New(kubeToken),
				CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cluster.Certificate().Raw}))},
			// The certificate of the API server does not verify against the system roots.
			"unverified": {Origin: cluster.URL, Token: secret.New(kubeToken)},
		}}
		setFixturePolicy(cfg, `allow() :- request("k8s.discovery", _).
allow() :- request("k8s", "staging", "web", Verb, R), matches(Verb, "get|list|watch"), R != "secrets".
allow() :- request("k8s", "staging", "web", Verb, "configmaps"), matches(Verb, "create|patch|delete").
allow() :- request("k8s", "staging", "web", "patch", "deployments.apps/scale", "api").
allow() :- request("k8s", "staging", "web", "create", "secrets").
allow() :- request("k8s", "staging", "web", "create", "pods/exec").
allow() :- request("k8s", "staging", "web", "create", "rolebindings.rbac.authorization.k8s.io").
allow() :- request("k8s.cluster", "staging", "list", "nodes").
allow() :- request("k8s", "unverified").
`)
	}, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, kube.ProxyRoute) && (r.ProtoMajor != 3 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "") {
				t.Error("the relay must identify the agent by HTTP/3 mTLS only")
			}
			next.ServeHTTP(w, r)
		})
	})
	// The configuration of the caller must not have an effect.
	ambient := filepath.Join(home, "config")
	if err := os.WriteFile(ambient, []byte("apiVersion: v1\nkind: Config\nclusters: [{name: a, cluster: {server: 'https://127.0.0.1:1'}}]\ncontexts: [{name: a, context: {cluster: a}}]\ncurrent-context: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(runTestEnv(home, f.gateway), "PATH="+links+":"+bin+":/usr/bin:/bin", "KUBECONFIG="+ambient, "BX_KUBE_CLUSTER=staging")
	if got := runCommand(t, work, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), gw, "init"); got.code != 0 {
		t.Fatal("init:", got.err)
	}
	run := func(args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, env, gw, append([]string{"kubectl"}, args...)...)
	}
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(work, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("cm.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: new, namespace: web}\ndata: {a: b}\n")
	write("sa-token.yaml", "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/service-account-token\nmetadata: {name: t, namespace: web, annotations: {kubernetes.io/service-account.name: admin}}\n")
	write("pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: web}\nspec: {containers: [{name: a, image: b}]}\n")

	for _, test := range []struct{ args, want string }{
		{"get pods -n web", "api-1"},
		{"get pod api-1 -n web -o yaml", "image: example"},
		{"get deploy api -n web -o name", "deployment.apps/api"},
		{"get nodes", "node-1"},
		{"logs api-1 -n web", "started"},
		{"version", "v1.35.0"},
		{"api-resources", "deployments"},
		{"scale deploy/api --replicas=3 -n web", "scaled"},
		{"create configmap made --from-literal=x=y -n web", "created"},
		{"create -f cm.yaml --validate=false", "created"},
		{"apply -f cm.yaml --validate=false", "configured"},
		{"apply --server-side -f cm.yaml --validate=false", "serverside-applied"},
		{"create secret generic made --from-literal=x=y -n web", "created"},
		{"delete configmap old -n web --wait=false", "deleted"},
	} {
		t.Run(test.args, func(t *testing.T) {
			if got := run(strings.Fields(test.args)...); got.code != 0 || !strings.Contains(got.out, test.want) {
				t.Errorf("exit %d: %s%s", got.code, got.out, got.err)
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		if got := runCommand(t, work, env, filepath.Join(links, "kubectl"), "get", "pods", "-n", "web"); got.code != 0 || !strings.Contains(got.out, "api-1") {
			t.Errorf("exit %d: %s%s", got.code, got.out, got.err)
		}
	})

	for _, test := range []struct{ args, want string }{
		{"get pods -A", `needs request("k8s.cluster", "staging", "list", "pods")`},
		{"get pods -n vault", `needs request("k8s", "staging", "vault", "list", "pods")`},
		{"get secret db -n web", `needs request("k8s", "staging", "web", "get", "secrets", "db")`},
		{"get namespace web", `needs request("k8s.cluster", "staging", "get", "namespaces", "web")`},
		{"delete pod api-1 -n web", `needs request("k8s", "staging", "web", "delete", "pods", "api-1")`},
		{"exec api-1 -n web -- id", "does not support exec"},
		{"port-forward api-1 8080 -n web", "does not support exec"},
		{"get --raw /api/v1/namespaces/web/services/x/proxy/", "does not recognize"},
		{"get --raw /api/v1/namespaces/web/services/x/proxy/y", "does not support proxying"},
		{"get --raw /metrics", "does not recognize"},
		{"create token default -n web", "does not support the subresource token"},
		{"create serviceaccount admin -n web", "does not support changes to serviceaccounts"},
		{"create rolebinding x --clusterrole=x --user=y -n web", "can give more access"},
		{"create namespace other", "only supports changes inside a namespace"},
		{"create -f sa-token.yaml --validate=false", "kubernetes.io/service-account-token"},
		{"create secret generic t --type=kubernetes.io/service-account-token -n web", "credentials for the cluster"},
		{"create -f pod.yaml --validate=false", `needs request("k8s", "staging", "web", "create", "pods")`},
		{"get pod moved -n web", "does not follow"},
	} {
		t.Run("refused "+test.args, func(t *testing.T) {
			before := len(cluster.seen())
			got := run(strings.Fields(test.args)...)
			if got.code == 0 || !strings.Contains(got.err, test.want) {
				t.Errorf("exit %d: %s%s", got.code, got.out, got.err)
			}
			for _, call := range cluster.seen()[before:] {
				_, path, _ := strings.Cut(call, " ")
				path, _, _ = strings.Cut(path, "?")
				discovery := path == "/api" || path == "/apis" || strings.Count(path, "/") <= 3 && !strings.Contains(path, "/namespaces") && !strings.HasSuffix(path, "/pods") || strings.HasPrefix(path, "/openapi")
				// Commands on a pod look it up first.
				if !discovery && !strings.HasPrefix(call, "GET /api/v1/namespaces/web/pods/") {
					t.Errorf("reached the cluster: %s", call)
				}
			}
		})
	}
	t.Run("local flags", func(t *testing.T) {
		for _, flag := range []string{"--as=admin", "--server=https://127.0.0.1:1", "--context=a", "--token=x", "-shttps://127.0.0.1:1"} {
			if got := run("get", "pods", flag); got.code != 2 || !strings.Contains(got.err, "BX_KUBE_CLUSTER") {
				t.Errorf("%s: exit %d: %s", flag, got.code, got.err)
			}
		}
	})
	other := func(name string) []string { return append(slices.Clone(env), "BX_KUBE_CLUSTER="+name) }
	for name, want := range map[string]string{"": "Set BX_KUBE_CLUSTER", "missing": "Check the cluster name", "unverified": "could not reach this cluster", "../x": "1–63"} {
		t.Run("cluster "+name, func(t *testing.T) {
			got := runCommand(t, work, other(name), gw, "kubectl", "get", "--raw", "/version")
			if got.code == 0 || !strings.Contains(got.err, want) {
				t.Errorf("exit %d: %s", got.code, got.err)
			}
		})
	}
	t.Run("offline", func(t *testing.T) {
		if got := runCommand(t, work, []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home}, gw, "kubectl", "version", "--client"); got.code != 0 || !strings.Contains(got.out, "Client Version") {
			t.Errorf("exit %d: %s", got.code, got.err)
		}
	})

	t.Run("watch", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, gw, "kubectl", "get", "pods", "-n", "web", "--watch-only", "-o", "name")
		cmd.Dir, cmd.Env = work, env
		var out syncBuffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for !strings.Contains(out.String(), "pod/api-1") && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if !strings.Contains(out.String(), "pod/api-1") {
			t.Errorf("the event did not arrive while the watch was open: %s", out.String())
		}
		// A background job can ignore an interrupt, which bx and kubectl then do too.
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		select {
		case <-cluster.ended:
		case <-time.After(10 * time.Second):
			t.Error("the watch in the cluster outlived kubectl")
		}
	})

	if log := f.log.String(); !strings.Contains(log, "kubernetes_request") || !strings.Contains(log, `privilege_change`) || strings.Contains(log, kubeToken) {
		t.Error("the audit log lacks the requests, or has the credential")
	}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && path != gw {
			if data, _ := os.ReadFile(path); strings.Contains(string(data), kubeToken) {
				t.Errorf("the credential is in %s", path)
			}
			if strings.Contains(path, "kube/cache") {
				t.Errorf("kubectl left a cache at %s", path)
			}
		}
		return nil
	})
	if t.Failed() {
		fmt.Println(strings.Join(cluster.seen(), "\n"))
	}
}
