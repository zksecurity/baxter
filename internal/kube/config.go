// Package kube reads Kubernetes API requests as Kubernetes authorizes them and
// forwards the supported ones to a configured cluster.
package kube

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

// PermAPI is the permission for one request to the API of a cluster.
const PermAPI = "k8s:api"

// ProxyRoute is followed by the name of the cluster and the path of the API.
const ProxyRoute = "/gw/v1/kubernetes/"

const (
	// APILabel names PermAPI on the owner page.
	APILabel = "Kubernetes API"
	// APIWarning explains to the owner what a request can reach.
	APIWarning = "Kubernetes requests act with Baxter's account in the cluster. A write to a workload can run any container there, with any service account of its namespace."
)

// Config has the clusters by the name that policies and agents use.
type Config struct {
	Clusters map[string]ClusterConfig `yaml:"clusters,omitempty"`
}

// ClusterConfig is one API server and Baxter's own credential for it.
type ClusterConfig struct {
	// Origin is the exact https://host[:port] of the API server.
	Origin string `yaml:"origin"`
	// CA verifies the API server instead of the system roots. Without it, the
	// origin must also have a public address.
	CA          string        `yaml:"ca,omitempty"`
	Token       secret.String `yaml:"token"`
	Description string        `yaml:"description,omitempty"`
}

var clusterName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ValidCluster reports whether s can name a configured cluster.
func ValidCluster(s string) bool { return clusterName.MatchString(s) }

// tokenSyntax is that of a bearer token in RFC 6750.
var tokenSyntax = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// Validate checks the clusters and writes each origin in its canonical form.
// Its errors never have the value of a token.
func (c Config) Validate() error {
	for _, name := range slices.Sorted(maps.Keys(c.Clusters)) {
		cluster, field := c.Clusters[name], "kubernetes.clusters."+name
		if !ValidCluster(name) {
			return check(fmt.Sprintf("invalid Kubernetes cluster name %q", name))
		}
		origin, err := secretpolicy.CanonicalHTTPSOrigin(cluster.Origin)
		if err != nil {
			return check(field + ".origin must be an exact https://host[:port] origin")
		}
		if strings.TrimSpace(cluster.CA) != "" {
			if err := cfgval.ValidateCAPEM(cluster.CA); err != nil {
				return cfgval.Check(field+".ca must be a PEM bundle of CA certificates", err)
			}
		}
		if cluster.Token.IsEmpty() {
			return cfgval.Required(field + ".token")
		}
		if !tokenSyntax.MatchString(cluster.Token.Reveal()) {
			return check(field + ".token is not a bearer token")
		}
		cluster.Origin = origin
		c.Clusters[name] = cluster
	}
	return nil
}

func check(message string) error { return cfgval.Check(message, errors.New(message)) }

// SameBacking reports whether two configurations reach the same API server
// with the same credential.
func (c ClusterConfig) SameBacking(other ClusterConfig) bool {
	return c.SameReach(other) && c.Token.Equal(other.Token)
}

// SameReach reports whether two configurations are for the same API server.
func (c ClusterConfig) SameReach(other ClusterConfig) bool {
	return c.Origin == other.Origin && c.CA == other.CA
}

// ClusterCapability describes a configured cluster without its credential or address.
type ClusterCapability struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Capabilities lists the configured clusters by name.
func (c Config) Capabilities() []ClusterCapability {
	out := make([]ClusterCapability, 0, len(c.Clusters))
	for name, cluster := range c.Clusters {
		out = append(out, ClusterCapability{Name: name, Description: cluster.Description})
	}
	slices.SortFunc(out, func(a, b ClusterCapability) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// PermissionCapabilities describes PermAPI.
func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{{
		Permission: PermAPI, Label: APILabel, Dangerous: true, Description: APIWarning,
		TargetFormat: "<cluster>", TargetKind: grantval.CapabilityTargetKindRequired, TargetSyntax: "<cluster>",
	}}
}

// UsageName is the name of a cluster's credential on the owner page.
func UsageName(cluster string) string { return "kubernetes:" + cluster }

// CredentialSummaries returns one row for each cluster, in map order.
func CredentialSummaries(c Config, loadedAt time.Time) []cfgval.CredentialSummary {
	var out []cfgval.CredentialSummary
	for name := range c.Clusters {
		out = append(out, cfgval.CredentialSummary{Name: UsageName(name), Type: "kubernetes-token", LoadedAt: loadedAt})
	}
	return out
}

// UILogFields allows the operator to see the action and its scope.
var UILogFields = map[string][]string{
	"kubernetes_request": {"agent_id", "grant", "permission", "target", "namespace", "verb", "resource", "name", "discovery", "reason", "status"},
}
