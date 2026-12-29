package kube

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func parse(t *testing.T, method, target string, header ...string) (*Call, *Refusal) {
	t.Helper()
	r := httptest.NewRequest(method, "https://baxter.internal"+ProxyRoute+"prod"+target, nil)
	for i := 0; i < len(header); i += 2 {
		if header[i+1] != "" {
			r.Header.Set(header[i], header[i+1])
		}
	}
	cluster, api, ok := SplitCluster(r.URL.Path)
	if !ok || cluster != "prod" {
		t.Fatalf("cluster %q", cluster)
	}
	return Parse(cluster, api, r)
}

func TestParse(t *testing.T) {
	const js = "application/json"
	for _, test := range []struct {
		method, target, contentType string
		want                        Request
	}{
		{"GET", "/api", "", Request{Discovery: true}},
		{"GET", "/apis?timeout=32s", "", Request{Discovery: true}},
		{"GET", "/apis/apps", "", Request{Discovery: true}},
		{"GET", "/apis/apps/v1", "", Request{Discovery: true}},
		{"GET", "/version", "", Request{Discovery: true}},
		{"GET", "/openapi/v2", "", Request{Discovery: true}},
		{"GET", "/openapi/v3/apis/apps/v1?hash=AB12", "", Request{Discovery: true}},
		{"GET", "/openapi/v3/api/v1", "", Request{Discovery: true}},
		{"GET", "/api/v1/pods", "", Request{Verb: "list", Resource: "pods"}},
		{"GET", "/api/v1/nodes/n1", "", Request{Verb: "get", Resource: "nodes", Name: "n1"}},
		{"GET", "/api/v1/namespaces", "", Request{Verb: "list", Resource: "namespaces"}},
		{"GET", "/api/v1/namespaces/web", "", Request{Verb: "get", Resource: "namespaces", Name: "web"}},
		{"GET", "/api/v1/namespaces/web/status", "", Request{Verb: "get", Resource: "namespaces/status", Name: "web"}},
		{"GET", "/api/v1/namespaces/web/pods?limit=500", "", Request{Namespace: "web", Verb: "list", Resource: "pods"}},
		{"GET", "/api/v1/namespaces/web/pods?watch=true", "", Request{Namespace: "web", Verb: "watch", Resource: "pods"}},
		{"GET", "/api/v1/namespaces/web/pods?watch=1&fieldSelector=metadata.name%3Da", "", Request{Namespace: "web", Verb: "watch", Resource: "pods", Name: "a"}},
		{"GET", "/api/v1/namespaces/web/pods?watch=false", "", Request{Namespace: "web", Verb: "list", Resource: "pods"}},
		{"GET", "/api/v1/namespaces/web/pods/proxy", "", Request{Namespace: "web", Verb: "get", Resource: "pods", Name: "proxy"}},
		{"GET", "/api/v1/namespaces/web/pods/a/log?follow=true&container=c", "", Request{Namespace: "web", Verb: "get", Resource: "pods/log", Name: "a"}},
		{"GET", "/apis/apps/v1/namespaces/web/deployments/api", "", Request{Namespace: "web", Verb: "get", Resource: "deployments.apps", Name: "api"}},
		{"GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles/system:node", "", Request{Verb: "get", Resource: "clusterroles.rbac.authorization.k8s.io", Name: "system:node"}},
		{"PATCH", "/apis/apps/v1/namespaces/web/deployments/api/scale", "application/merge-patch+json", Request{Namespace: "web", Verb: "patch", Resource: "deployments.apps/scale", Name: "api"}},
		{"POST", "/apis/example.com/v1alpha1/namespaces/web/widgets?dryRun=All", js, Request{Namespace: "web", Verb: "create", Resource: "widgets.example.com"}},
		{"PUT", "/api/v1/namespaces/web/configmaps/a", js, Request{Namespace: "web", Verb: "update", Resource: "configmaps", Name: "a"}},
		{"DELETE", "/api/v1/namespaces/web/pods/a", "", Request{Namespace: "web", Verb: "delete", Resource: "pods", Name: "a"}},
		// Only a read can be narrowed to one object by its selector.
		{"DELETE", "/api/v1/namespaces/web/pods?fieldSelector=metadata.name%3Da", "", Request{Namespace: "web", Verb: "deletecollection", Resource: "pods"}},
	} {
		c, refusal := parse(t, test.method, test.target, "Content-Type", test.contentType)
		if refusal != nil || len(c.Checks) != 1 || c.Checks[0] != test.want {
			t.Errorf("%s %s: %+v, %v", test.method, test.target, c, refusal)
		}
	}
}

// A server-side apply creates an object that is not there.
func TestApplyNeedsCreate(t *testing.T) {
	c, refusal := parse(t, "PATCH", "/api/v1/namespaces/web/configmaps/a?fieldManager=x&force=true", "Content-Type", applyPatch)
	want := []Request{{Namespace: "web", Verb: "patch", Resource: "configmaps", Name: "a"}, {Namespace: "web", Verb: "create", Resource: "configmaps", Name: "a"}}
	if refusal != nil || !slices.Equal(c.Checks, want) {
		t.Errorf("%+v, %v", c, refusal)
	}
}

func TestParseRefuses(t *testing.T) {
	const js, web = "application/json", "/api/v1/namespaces/web"
	for _, target := range []string{
		// Another spelling of a path, or one that is not an object of the API.
		"/", "/api/", "/metrics", "/healthz", "/logs", "/debug/pprof", "/api/v1//pods", "/api/v1/namespaces/web/../vault/pods", "/api/v1/namespaces/web/./pods",
		"/api/v1/namespaces/web/pods/a%2Flog", "/api/v1/namespaces/web%2Fpods", "/api/v1/pods/", "/apis/unknown/v1/things", "/api/v1/namespaces/web/pods/a/log/x",
		"/api/v1/namespaces/Web/pods", "/api/v1/namespaces/web/Pods", "/api/v1/namespaces/web/pods/a*", "/api/v1/namespaces/web/pods/a;b",
		"/api/v1/watch/namespaces/web/pods", "/api/v1/proxy/namespaces/web/pods/a",
		// Subresources that do more than read.
		web + "/pods/a/exec?command=id", web + "/pods/a/attach", web + "/pods/a/portforward", web + "/pods/a/proxy", web + "/pods/a/proxy/x/y/z",
		web + "/services/a/proxy", web + "/services/a/proxy/x", "/api/v1/nodes/n/proxy", "/api/v1/nodes/n/proxy/run/web/a/b", web + "/services/a/log",
		// Queries.
		web + "/pods?watch=maybe", web + "/pods?limit=1&limit=2", web + "/pods?unknown=1", web + "/pods/a?watch=true", web + "/pods/a/log?insecureSkipTLSVerifyBackend=true",
		web + "/pods/a?fieldSelector=metadata.name%3Db", "/version?x=1",
	} {
		if c, refusal := parse(t, "GET", target); refusal == nil {
			t.Errorf("GET %s: %+v", target, c.Checks)
		}
	}
	for _, target := range []string{
		"POST " + web + "/pods/a/exec", "POST " + web + "/pods/a/eviction", "POST " + web + "/pods/a/binding", "POST " + web + "/bindings",
		"POST " + web + "/serviceaccounts/default/token", "POST " + web + "/serviceaccounts", "PATCH " + web + "/serviceaccounts/default", "DELETE " + web + "/serviceaccounts/default",
		"PATCH " + web + "/pods/a/ephemeralcontainers", "PUT " + web + "/pods/a/resize", "PUT " + web + "/pods/a/status", "PUT " + web + "/finalize",
		"POST /api/v1/namespaces", "DELETE /api/v1/namespaces/web", "PATCH /api/v1/nodes/n", "POST /api/v1/pods", "DELETE /api/v1/pods",
		"POST /apis/rbac.authorization.k8s.io/v1/namespaces/web/rolebindings", "POST /apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/web/roles/a", "POST /apis/authorization.openshift.io/v1/namespaces/web/rolebindings",
		"POST /apis/authorization.k8s.io/v1/namespaces/web/localsubjectaccessreviews", "POST /apis/authentication.k8s.io/v1/tokenreviews",
		"POST /apis/certificates.k8s.io/v1/certificatesigningrequests", "POST /apis/apiextensions.k8s.io/v1/customresourcedefinitions",
		"POST /apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations", "POST /version", "OPTIONS " + web + "/pods", "HEAD " + web + "/pods",
	} {
		method, path, _ := strings.Cut(target, " ")
		if c, refusal := parse(t, method, path, "Content-Type", js); refusal == nil {
			t.Errorf("%s: %+v", target, c.Checks)
		}
	}
	for _, header := range [][]string{
		{"Impersonate-User", "admin"}, {"Impersonate-Group", "system:masters"}, {"impersonate-extra-scopes", "x"}, {"X-Remote-User", "admin"},
		{"Upgrade", "websocket"},
	} {
		if _, refusal := parse(t, "GET", web+"/pods", header...); refusal == nil {
			t.Errorf("accepts the header %s", header[0])
		}
	}
	for _, header := range [][]string{
		nil, {"Content-Type", "application/yaml"}, {"Content-Type", applyPatch}, {"Content-Type", js, "Content-Encoding", "gzip"},
	} {
		if _, refusal := parse(t, "POST", web+"/configmaps", header...); refusal == nil {
			t.Errorf("accepts a body as %q", header)
		}
	}
}

func TestLongNames(t *testing.T) {
	for n, ok := range map[int]bool{maxName: true, maxName + 1: false} {
		if _, refusal := parse(t, "GET", "/api/v1/namespaces/web/pods/"+strings.Repeat("a", n)); (refusal == nil) != ok {
			t.Errorf("%d: %v", n, refusal)
		}
	}
}

func TestSelectedName(t *testing.T) {
	for selector, want := range map[string]string{
		"metadata.name=a": "a", "metadata.name==a": "a", "status.phase=Running,metadata.name=a": "a",
		"": "", "metadata.name!=a": "", "metadata.name=": "", "metadata.name=a,metadata.name=b": "", `metadata.name=a\,b`: "", "metadata.namespace=a": "",
	} {
		if got := selectedName(selector); got != want {
			t.Errorf("%q selects %q", selector, got)
		}
	}
}

// Only a few headers reach the cluster.
func TestHeaders(t *testing.T) {
	c, refusal := parse(t, "POST", "/api/v1/namespaces/web/configmaps", "Content-Type", "application/json; charset=utf-8", "Accept", "application/json", "Accept-Encoding", "gzip",
		"Authorization", "Bearer x", "Cookie", "a=b", "X-Forwarded-For", "1.2.3.4", "Connection", "x", "Kubectl-Command", "create")
	if refusal != nil {
		t.Fatal(refusal)
	}
	want := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}, "Accept-Encoding": {"gzip"}}
	if len(c.header) != len(want) {
		t.Errorf("headers: %v", c.header)
	}
	for name := range want {
		if !slices.Equal(c.header[name], want[name]) {
			t.Errorf("%s: %q", name, c.header[name])
		}
	}
}

func protobufSecret(types ...string) string {
	var secret []byte
	secret = protowire.AppendTag(secret, 1, protowire.BytesType)
	secret = protowire.AppendString(secret, "\x0a\x01t")
	for _, kind := range types {
		secret = protowire.AppendTag(secret, secretType, protowire.BytesType)
		secret = protowire.AppendString(secret, kind)
	}
	message := protowire.AppendTag(nil, unknownRaw, protowire.BytesType)
	return "k8s\x00" + string(protowire.AppendBytes(message, secret))
}

func TestSecretBody(t *testing.T) {
	const account = "kubernetes.io/service-account-token"
	encoded := protobufSecret("Opaque")
	for _, test := range []struct {
		media, body string
		ok          bool
	}{
		{"application/json", `{"kind":"Secret","data":{"a":"Yg=="}}`, true},
		{"application/json", `{"type":"Opaque"}`, true},
		{"application/json", `{"type":"` + account + `"}`, false},
		{"application/json", `{"type":"kubernetes.io\/service\u002daccount-token"}`, false},
		{"application/json", `{"type":"bootstrap.kubernetes.io/token"}`, false},
		{"application/json", `{"type":"Opaque","type":"` + account + `"}`, false},
		{"application/json", `{"Type":"Opaque"}`, false},
		{"application/json", `{"type":{}}`, false},
		{"application/json", `[]`, false},
		{"application/json", ``, false},
		{applyPatch, `{"type":"` + account + `"}`, false},
		{applyPatch, "type: Opaque", false}, // Baxter does not read YAML
		{applyPatch, `{"type":"Opaque"}`, true},
		{protobuf, encoded, true},
		{protobuf, protobufSecret(), true},
		{protobuf, protobufSecret(account), false},
		{protobuf, protobufSecret(account, "Opaque"), false},
		{protobuf, protobufSecret("Opaque", account), false},
		{protobuf, encoded[:len(encoded)-1], false},
		{protobuf, strings.TrimPrefix(encoded, "k8s\x00"), false},
		{protobuf, "k8s\x00", false},
		{protobuf, encoded + "\x1a\x04gzip", false},
		{protobuf, `{"type":"Opaque"}`, false},
	} {
		method, target := "POST", "/api/v1/namespaces/web/secrets"
		if test.media == applyPatch {
			method, target = "PATCH", target+"/a"
		}
		c, refusal := parse(t, method, target, "Content-Type", test.media)
		if refusal != nil {
			t.Fatal(refusal)
		}
		if refusal := c.SetBody([]byte(test.body)); (refusal == nil) != test.ok {
			t.Errorf("%s %q: %v", test.media, test.body, refusal)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, path := range []string{"api/v1/namespaces/web/pods/a/log", "apis/apps/v1/deployments", "openapi/v3/api/v1", "api//v1", "api/v1/namespaces/web/pods/a/exec"} {
		f.Add("GET", path, "watch=true")
	}
	f.Fuzz(func(t *testing.T, method, path, query string) {
		r := httptest.NewRequest("GET", "https://baxter.internal/", nil)
		r.Method, r.URL.Path, r.URL.RawQuery = method, "/"+path, query
		r.Header.Set("Content-Type", "application/json")
		c, refusal := Parse("prod", "/"+path, r)
		if refusal != nil {
			return
		}
		for _, check := range c.Checks {
			if !check.Discovery && !Reads(check.Verb) && check.Namespace == "" {
				t.Errorf("a cluster-wide change: %s %s", method, path)
			}
			if check.Discovery == (check.Verb != "" || check.Resource != "") {
				t.Errorf("%s %s is %+v", method, path, check)
			}
		}
		for _, bad := range []string{"..", "//", "exec", "attach", "portforward", "/proxy/", "?", "%"} {
			if strings.Contains(c.path, bad) && !strings.Contains(strings.Join([]string{c.Checks[0].Name, c.Checks[0].Namespace, c.Checks[0].Resource}, " "), bad) && !c.Checks[0].Discovery {
				t.Errorf("%q has %q", c.path, bad)
			}
		}
	})
}
