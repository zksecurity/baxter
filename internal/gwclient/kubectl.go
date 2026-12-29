package gwclient

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/zksecurity/baxter/internal/buildinfo"
	"github.com/zksecurity/baxter/internal/kube"
	"github.com/zksecurity/baxter/internal/localproxy"
	"github.com/zksecurity/baxter/internal/secret"
)

// EnvKubeCluster selects the cluster of bx kubectl.
const EnvKubeCluster = "BX_KUBE_CLUSTER"

// ErrKubeUsage reports a cluster name that Baxter cannot have.
var ErrKubeUsage = errors.New("invalid Kubernetes cluster selection")

// noCluster is a name that no cluster can have. Local commands of kubectl, such as
// help or kustomize, work without a cluster. Others get an error that explains it.
const noCluster = "-"

// PrepareKubectl starts the local endpoint for one kubectl and returns its
// environment. It does not open the enrollment until kubectl sends a request.
func (relay *ToolRelay) PrepareKubectl(ctx context.Context, opts SessionOptions, parent []string) ([]string, error) {
	cluster := defaultGetenv(opts.Getenv)(EnvKubeCluster)
	if cluster == "" {
		cluster = noCluster
	} else if !kube.ValidCluster(cluster) {
		return nil, safeSentinel(ErrKubeUsage, ": set "+EnvKubeCluster+" to a name of 1–63 lowercase letters, digits, dots, underscores or hyphens")
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	opts.Mode = CallModeWrapper
	open := sync.OnceValues(func() (http.Handler, error) {
		s, err := OpenGatewaySession(ctx, opts)
		if err != nil {
			return nil, err
		}
		s.closeWith(ctx, cancel)
		return toolReverseProxy(s), nil
	})
	local := localToolToken("bxk8s_", 32)
	endpoint, err := localproxy.Start(ctx, time.Now().Add(24*time.Hour), nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !localKubectl(r, local) {
			kube.WriteError(w, http.StatusUnauthorized, "Local Kubernetes authentication required.")
			return
		}
		if cluster == noCluster {
			kube.WriteError(w, http.StatusBadRequest, "Set "+EnvKubeCluster+" to the name of a configured cluster. See bx docs kubectl.")
			return
		}
		// The connection to Baxter cannot be upgraded. Say why, not that it failed.
		if r.Header.Get("Upgrade") != "" {
			kube.WriteError(w, http.StatusForbidden, "Baxter does not support exec, attach, cp and port-forward. See bx docs kubectl.")
			return
		}
		dest, err := open()
		if err != nil {
			kube.WriteError(w, http.StatusForbidden, FormatClientError(err))
			return
		}
		prefix := kube.ProxyRoute + cluster
		if r.URL.RawPath != "" {
			r.URL.RawPath = prefix + r.URL.RawPath
		}
		r.URL.Path = prefix + r.URL.Path
		r.Header.Set("User-Agent", BinaryName+"/"+buildinfo.Version)
		dest.ServeHTTP(w, r)
	}))
	if err != nil {
		cancel()
		return nil, err
	}
	relay.endpoint, relay.release = endpoint, cancel
	config, err := kubeconfig(cluster, endpoint.Origin, local)
	if err != nil {
		return nil, err // the caller closes relay
	}
	file, err := localproxy.SealedFile("bx-kubeconfig", config)
	if err != nil {
		return nil, err
	}
	relay.files = append(relay.files, file)
	return kubectlEnvironment(parent), nil
}

// localKubectl checks the token of this invocation, and removes it and every other
// credential. Baxter knows the agent by its certificate.
func localKubectl(r *http.Request, local secret.String) bool {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+local.Reveal())) != 1 {
		return false
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
		r.Header.Del(name)
	}
	return true
}

// kubeconfig is all that kubectl knows. The token only works at the local endpoint
// while this command runs.
func kubeconfig(cluster, origin string, local secret.String) ([]byte, error) {
	type named map[string]any
	if cluster == noCluster {
		cluster = "none"
	}
	return yaml.Marshal(named{
		"apiVersion": "v1", "kind": "Config", "current-context": cluster,
		"clusters": []named{{"name": cluster, "cluster": named{"server": origin, "certificate-authority": localproxy.ChildCAPath}}},
		"users":    []named{{"name": "baxter", "user": named{"token": local.Reveal()}}},
		"contexts": []named{{"name": cluster, "context": named{"cluster": cluster, "user": "baxter"}}},
	})
}

// kubectlEnvironment replaces the configuration of the caller. The address of the local
// endpoint is new each time, so a cache on disk would only grow.
func kubectlEnvironment(parent []string) []string {
	return setEnvVar(setEnvVar(StripBootstrapEnv(parent), "KUBECONFIG", localproxy.ChildFilePath), "KUBECACHEDIR", os.DevNull)
}

// KubectlConflict returns the flag in args that selects another server or identity than
// the local endpoint, or "". It leaves out --user, which some commands have for another
// purpose: the configuration for the endpoint has no other user to select.
func KubectlConflict(args []string) string {
	for _, arg := range args {
		if arg == "--" {
			return ""
		}
		flag, _, _ := strings.Cut(arg, "=")
		switch flag {
		case "--kubeconfig", "--context", "--cluster", "--server", "--token", "--username", "--password",
			"--as", "--as-group", "--as-uid", "--as-user-extra", "--certificate-authority", "--client-certificate", "--client-key",
			"--insecure-skip-tls-verify", "--tls-server-name":
			return flag
		}
		if strings.HasPrefix(arg, "-s") {
			return "-s"
		}
	}
	return ""
}
