package kube

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/secret"
)

func TestValidate(t *testing.T) {
	good := ClusterConfig{Origin: "https://K8s.example.internal:6443/", Token: secret.New("eyJhbGciOi.x_y-z")}
	c := Config{Clusters: map[string]ClusterConfig{"prod": good}}
	if err := c.Validate(); err != nil || c.Clusters["prod"].Origin != "https://k8s.example.internal:6443" {
		t.Errorf("%v, %q", err, c.Clusters["prod"].Origin)
	}
	const token = "private value"
	for name, change := range map[string]func(*ClusterConfig){
		"http":           func(c *ClusterConfig) { c.Origin = "http://k8s.example.internal" },
		"path":           func(c *ClusterConfig) { c.Origin += "clusters/1" },
		"no origin":      func(c *ClusterConfig) { c.Origin = "" },
		"no token":       func(c *ClusterConfig) { c.Token = secret.String{} },
		"malformed":      func(c *ClusterConfig) { c.Token = secret.New(token) },
		"another header": func(c *ClusterConfig) { c.Token = secret.New("a\r\nImpersonate-User: b") },
		"bad CA":         func(c *ClusterConfig) { c.CA = "none" },
	} {
		cluster := good
		change(&cluster)
		err := Config{Clusters: map[string]ClusterConfig{"prod": cluster}}.Validate()
		if err == nil || strings.Contains(err.Error(), token) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"", "-", "Prod", "a/b", "..", strings.Repeat("a", 64)} {
		if (Config{Clusters: map[string]ClusterConfig{name: good}}).Validate() == nil {
			t.Errorf("accepts the name %q", name)
		}
	}
}
