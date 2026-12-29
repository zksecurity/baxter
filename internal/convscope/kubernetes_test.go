package convscope

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/kube"
)

// kubeRequest reads "namespace verb resource name", with - for what is missing.
func kubeRequest(cluster, text string) requestinfo.RequestInfo {
	req := requestinfo.RequestInfo{Permission: kube.PermAPI, Target: cluster, AgentID: "brisk-otter"}
	if text == "discovery" {
		req.Kubernetes.Discovery = true
		return req
	}
	f := strings.Fields(strings.ReplaceAll(text+" - -", "-", " \x00 "))
	for i := range f {
		f[i] = strings.Trim(f[i], "\x00")
	}
	req.Kubernetes = requestinfo.Kubernetes{Namespace: f[0], Verb: f[1], Resource: f[2], Name: f[3]}
	return req
}

func TestKubernetesPolicies(t *testing.T) {
	const everything = "allow() :- request(\"k8s\").\nallow() :- request(\"k8s.cluster\").\n"
	for _, test := range []struct {
		policy  string
		yes, no string // requests separated by commas
		cluster string
	}{
		{policy: "", no: "discovery, web list pods, - list nodes"},
		{policy: `allow() :- request("k8s.discovery", "prod").`, yes: "discovery", no: "web list pods, - list nodes"},
		// Rules for a namespace never cover the cluster, and the other way round.
		{policy: `allow() :- request("k8s", "prod").`, yes: "web list pods, web delete pods a", no: "discovery, - list pods, - list nodes, - get namespaces web"},
		{policy: `allow() :- request("k8s.cluster", "prod").`, yes: "- list pods, - get nodes a", no: "web list pods, discovery"},
		{policy: `allow() :- request("k8s", "prod", "web", "get", "pods").`, yes: "web get pods a", no: "web list pods, web get pods/log a, vault get pods a, web delete pods a"},
		{policy: `allow() :- request("k8s", "PROD", "Web", "Get", "Pods").`, yes: "web get pods a"},
		// A rule for one object is not for all of them, or for a new one.
		{policy: `allow() :- request("k8s", "prod", "web", _, "deployments.apps", "api").`, yes: "web patch deployments.apps api", no: "web list deployments.apps, web create deployments.apps, web patch deployments.apps/scale api"},
		{policy: `allow() :- request("k8s", "prod", "web", V, R), matches(V, "get|list|watch"), R != "secrets".`, yes: "web list pods, web watch deployments.apps", no: "web list secrets, web delete pods a"},
		{policy: `allow() :- request("k8s", "staging").`, no: "web list pods"},
		// A denial also counts for what reaches the same objects in another way.
		{policy: everything + `deny() :- request("k8s", "prod", "vault").`, yes: "web list pods, - list nodes, - get nodes a", no: "vault get pods a, - list pods, - watch secrets"},
		{policy: everything + `deny() :- request("k8s", "prod", _, "get", "secrets").`, yes: "web list pods, web create secrets", no: "web list secrets, web watch secrets, - list secrets"},
		{policy: everything + `deny() :- request("k8s", "prod", "web", "get", "secrets", "db").`, yes: "web get secrets other", no: "web get secrets db, web list secrets, - list secrets"},
		{policy: everything + `deny() :- request("k8s", "prod", "web", "delete", "pods", "a").`, yes: "web delete pods b", no: "web delete pods a, web deletecollection pods"},
		{policy: everything + `deny() :- request("k8s", "prod", "web", "patch", "deployments.apps").`, no: "web patch deployments.apps a, web update deployments.apps a"},
		{policy: everything + `deny() :- request("k8s", "prod", "web", "patch", "deployments.apps/scale").`, no: "web patch deployments.apps a, web patch deployments.apps/scale a"},
		{policy: everything + `deny() :- request("k8s", "prod", "web", "get", "deployments.apps", "api").`,
			yes: "web get deployments.apps/status other, vault get deployments.apps/status api",
			no:  "web get deployments.apps/status api, web get deployments.apps/scale api"},
		{policy: everything + `deny() :- request("k8s", "prod", "web", "get", "pods/status", "private").`,
			yes: "web get pods other, web get pods/log private, vault list pods",
			no:  "web get pods private, web list pods, web watch pods, - list pods, - watch pods"},
		{policy: everything + `deny() :- request("k8s.cluster", "prod", "get", "nodes", "private").`,
			yes: "- get nodes/status other", no: "- get nodes/status private"},
		{policy: everything + `deny() :- request("k8s", "prod", "web", "patch", "deployments.apps", "api").`,
			yes: "web patch deployments.apps/scale other, web get deployments.apps/scale api",
			no:  "web patch deployments.apps/scale api, web update deployments.apps/scale api"},
		{policy: everything + `deny() :- request("k8s", "prod", "web", "create", "configmaps").`, yes: "web patch configmaps a", no: "web create configmaps, web update configmaps a"},
	} {
		if test.policy != "" {
			if err := (Policies{Manual: test.policy}).Check(); err != nil {
				t.Errorf("%s: %v", test.policy, err)
			}
		}
		for want, requests := range map[bool]string{true: test.yes, false: test.no} {
			for text := range strings.SplitSeq(requests, ", ") {
				if text == "" {
					continue
				}
				run := Evaluate(t.Context(), test.policy, Facts{Agent: "brisk-otter"}, kubeRequest("prod", text))
				if (run.Allow && !run.Deny && !run.DeniesSome) != want || run.Error != "" {
					t.Errorf("%s\n%s: %+v", test.policy, text, run)
				}
			}
		}
	}
}

func TestKubernetesPolicyMistakes(t *testing.T) {
	for policy, want := range map[string]string{
		`allow() :- request("k8s", "prod", "web", "read", "pods").`:          "no Kubernetes verb",
		`allow() :- request("k8s", "prod", "web", "get", "deployments").`:    "API group",
		`allow() :- request("k8s", "prod", "web", "get", "pod").`:            "plural",
		`allow() :- request("k8s", "prod", "web", "create", "pods/exec").`:   "does not support",
		`allow() :- request("k8s", "prod", "web", V), matches(V, "read.*").`: "no kubeverb matches",
		`allow() :- request("k8s", "prod", "web", "get", "pods", "a", "b").`: "",
		`allow() :- request("k8s.cluster", "prod", "web", "list", "pods").`:  "no Kubernetes verb",
	} {
		if err := (Policies{Manual: policy}).Check(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", policy, err)
		}
	}
}

// Whatever does not come from the parser of internal/kube is refused.
func TestMalformedKubernetesRequests(t *testing.T) {
	good := kubeRequest("prod", "web list pods")
	for name, change := range map[string]func(*requestinfo.RequestInfo){
		"no cluster":          func(r *requestinfo.RequestInfo) { r.Target = "" },
		"nothing":             func(r *requestinfo.RequestInfo) { r.Kubernetes = requestinfo.Kubernetes{} },
		"no verb":             func(r *requestinfo.RequestInfo) { r.Kubernetes.Verb = "" },
		"an unknown verb":     func(r *requestinfo.RequestInfo) { r.Kubernetes.Verb = "impersonate" },
		"no resource":         func(r *requestinfo.RequestInfo) { r.Kubernetes.Resource = "" },
		"a pattern":           func(r *requestinfo.RequestInfo) { r.Kubernetes.Namespace = "*" },
		"more than discovery": func(r *requestinfo.RequestInfo) { r.Kubernetes.Discovery = true },
	} {
		req := good
		change(&req)
		if run := Evaluate(t.Context(), `allow() :- request(_).`, Facts{Agent: "a"}, req); run.Allow {
			t.Errorf("%s is allowed", name)
		}
	}
}

func TestKubernetesHelper(t *testing.T) {
	const policy = `k8s_read_namespace("prod", "web").`
	for text, want := range map[string]bool{
		"discovery": true, "web list pods": true, "web get pods/log a": true, "web watch deployments.apps": true,
		"web list secrets": false, "web get secrets a": false, "vault list pods": false, "- list pods": false, "- list nodes": false, "web delete pods a": false,
	} {
		if run := (Explorer{}).Check(t.Context(), policy, kubeRequest("prod", text)); run.Allow != want || run.Error != "" {
			t.Errorf("%s: %+v", text, run)
		}
	}
	if run := (Explorer{}).Check(t.Context(), policy, kubeRequest("staging", "discovery")); run.Allow {
		t.Error("the helper is for every cluster")
	}
}
