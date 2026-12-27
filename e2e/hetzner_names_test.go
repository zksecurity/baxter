//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// fakeServers is the part of the Hetzner API that these tests need: servers with a name.
type fakeServers struct {
	mu      sync.Mutex
	token   string
	names   map[int]string
	changes []string // such as DELETE /v1/servers/7
}

func (f *fakeServers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, `{"error":{"code":"unauthorized","message":"unauthorized"}}`, http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/cloud")
	if r.Method != http.MethodGet {
		f.changes = append(f.changes, r.Method+" "+path)
	}
	server := func(id int) map[string]any {
		return map[string]any{"id": id, "name": f.names[id], "status": "running", "labels": map[string]string{}, "volumes": []int{}, "backup_window": nil, "placement_group": nil, "protection": map[string]bool{"delete": false, "rebuild": false},
			"load_balancers": []int{}, "private_net": []any{},
			"public_net":  map[string]any{"ipv4": nil, "ipv6": nil, "floating_ips": []int{}, "firewalls": []any{}},
			"server_type": map[string]any{"id": 1, "name": "cx23"}, "location": map[string]any{"id": 1, "name": "fsn1"}}
	}
	action := map[string]any{"id": 1, "command": "x", "status": "success", "progress": 100}
	id, _ := strconv.Atoi(strings.TrimPrefix(path, "/v1/servers/"))
	answer := map[string]any{"meta": map[string]any{"pagination": map[string]any{"page": 1, "per_page": 50, "previous_page": nil, "next_page": nil, "last_page": 1, "total_entries": 0}}}
	switch {
	case strings.HasPrefix(path, "/v1/actions"):
		answer["actions"], answer["action"] = []any{action}, action
	case path == "/v1/images":
		answer["images"] = []any{}
	case path == "/v1/servers":
		all := []any{}
		for id, name := range f.names {
			if want := r.URL.Query().Get("name"); want == "" || want == name {
				all = append(all, server(id))
			}
		}
		answer["servers"] = all
	case f.names[id] == "":
		w.WriteHeader(http.StatusNotFound)
		answer["error"] = map[string]any{"code": "not_found", "message": "not found"}
	case r.Method == http.MethodGet:
		answer["server"] = server(id)
	case r.Method == http.MethodPut:
		var change struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&change)
		f.names[id] = change.Name
		answer["server"] = server(id)
	case r.Method == http.MethodDelete:
		delete(f.names, id)
		answer["action"] = action
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func (f *bearerFixture) approvePolicy(t *testing.T, rules ...string) {
	t.Helper()
	var asked struct {
		RequestID string `json:"request_id"`
	}
	f.gateway.expect(t, f.owner, "/gw/v1/intents", "", map[string]any{"policy": strings.Join(rules, "\n")}, http.StatusOK, &asked)
	f.approve(t, asked.RequestID)
}

// A policy can use the names of requests and the method and path, and the name of the server.
func TestIntegrationNamesOfHetznerRequests(t *testing.T) {
	f := newConfiguredBearerFixture(t, time.Hour, nil)
	api := &fakeServers{token: testProjectSecret, names: map[int]string{7: "db", 8: "web-1", 9: "old", 10: "keep"}}
	f.upstream.Config.Handler = api
	f.approvePolicy(t,
		`allow() :- request("hcloud", "fixture", "GET").`,
		`allow() :- request("hcloud.server.delete", "fixture"), resource("web-1").`,
		`allow() :- request("hcloud.server.delete", "fixture", "9").`,
		`allow() :- request("hcloud", "fixture", "DELETE", "/v1/servers/10").`,
		`deny() :- request("hcloud.server.delete", "fixture", "10").`,
		`allow() :- request("hcloud.server.update", "fixture").`)
	b := f.issue(t, "hetzner/fixture", "")
	send := func(method, path, body string, want int) {
		t.Helper()
		f.requestBody(t, f.owner, method, "/hcloud/fixture/v1/"+path, b.Token, strings.NewReader(body), want)
	}
	send("GET", "servers", "", http.StatusOK)
	send("DELETE", "servers/7", "", http.StatusForbidden)
	send("DELETE", "servers/8", "", http.StatusOK)
	send("DELETE", "servers/9", "", http.StatusOK)
	send("DELETE", "servers/10", "", http.StatusForbidden)
	// An agent that may rename servers gets around a rule for a name. That is why the name of a
	// server is no limit for such an agent, and its ID is.
	send("PUT", "servers/7", `{"name":"web-1"}`, http.StatusOK)
	send("DELETE", "servers/7", "", http.StatusOK)
	if want := []string{"DELETE /v1/servers/8", "DELETE /v1/servers/9", "PUT /v1/servers/7", "DELETE /v1/servers/7"}; !slices.Equal(api.changes, want) {
		t.Errorf("got %q, want %q", api.changes, want)
	}
}

// The hcloud tool also works with the token as a secret, by method and path. GW_HCLOUD_ORACLE is
// the path of the tool.
func TestIntegrationHCloudWithSecret(t *testing.T) {
	hcloud := os.Getenv("GW_HCLOUD_ORACLE")
	if hcloud == "" {
		t.Skip("set GW_HCLOUD_ORACLE")
	}
	root, work := t.TempDir(), t.TempDir()
	gw := buildRunGW(t, root)
	f := newConfiguredBearerFixture(t, time.Hour, nil)
	api := &fakeServers{token: testForwardSecret, names: map[int]string{7: "db", 8: "web-1"}}
	f.upstream.Config.Handler = api
	env := append(runTestEnv(root, f.gateway), "BX_CLIENT_TOKEN="+enrolled.Token, "HOME="+work, "HZ=bxref:token/fixture@"+f.upstream.URL)
	policy := `allow() :- request("secret.use", "fixture", _, "GET").
allow() :- request("secret.use", "fixture", _, "DELETE", "/cloud/v1/servers/8").`
	if err := os.WriteFile(filepath.Join(work, "policy.dl"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	asked := runCommand(t, work, env, gw, "request", "--policy", "policy.dl")
	_, id, _ := strings.Cut(asked.out, "request_id: ")
	id, _, ok := strings.Cut(id, "\n")
	if !ok {
		t.Fatalf("request: %+v", asked)
	}
	f.approve(t, id)
	// One bx run for all of them, so that Baxter decides about each request of one bearer.
	const script = `
export HCLOUD_CONFIG=/dev/null HCLOUD_TOKEN="$HZ" HCLOUD_ENDPOINT="$HZ_BX_URL/cloud/v1" SSL_CERT_FILE="$HZ_BX_CA_FILE"
"$1" server list -o noheader -o columns=name || exit 1
"$1" server delete web-1 || exit 2
"$1" server delete db && exit 3
exit 0`
	got := runCommand(t, work, env, gw, "run", "/bin/sh", "-c", script, "sh", hcloud)
	if got.code != 0 || !strings.Contains(got.out, "Server web-1 deleted") {
		t.Errorf("%+v", got)
	}
	t.Logf("what the tool says about a refusal: %q", got.err)
	if want := []string{"DELETE /v1/servers/8"}; !slices.Equal(api.changes, want) {
		t.Errorf("got %q, want %q", api.changes, want)
	}
}
