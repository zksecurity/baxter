package gwclient

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
)

// policyHintSession enrolls an agent with the real Baxter, its policy
// changed by configure, and returns the session and its capabilities.
func policyHintSession(t *testing.T, configure func(*config.Config)) (*GatewaySession, CapabilitiesResponse) {
	t.Helper()
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	rt := startRealAPITestServerWith(t, baseNow, configure)
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: rt.env(gwDir), Now: rt.Now}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: rt.envNoToken(gwDir), Now: rt.Now})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	caps, err := sess.GetCapabilities(context.Background())
	if err != nil {
		t.Fatalf("GetCapabilities: %v", err)
	}
	return sess, caps
}

// requireHintAccepted fails unless Baxter accepts every pair msg tells
// the agent to bx add.
func TestProjectSelectionRequiresNoGrant(t *testing.T) {
	// Direct selection still works without the catalog. A shorthand must
	// be unambiguous. Neither is authorization to perform a request.
	_, caps := policyHintSession(t, func(cfg *config.Config) {
		client := cfg.Clients["dev-client"]
		client.Policy = `approval() :- request("hcloud","staging").`
		cfg.Clients["dev-client"] = client
	})
	if len(caps.HetznerProjects) != 0 {
		t.Fatal("project inventory visible without catalog")
	}
	if project, err := matchHCloudProject("staging", nil, caps.HetznerProjects, time.Now()); err != nil || project != "staging" {
		t.Fatalf("explicit project: %q, %v", project, err)
	}
	if _, err := matchHCloudProject("", nil, caps.HetznerProjects, time.Now()); err == nil {
		t.Fatal("inferred project without catalog")
	}
}
