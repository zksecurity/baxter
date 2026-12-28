package sshpolicy

import (
	"testing"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

func TestWidePair(t *testing.T) {
	target := grantval.Target{Kind: grantval.TargetBox, Box: "dev"}
	wide, ok := WidePair(grantval.Pair{Permission: "ssh:dev:agent:exec", Target: target})
	if !ok || wide.Permission != "ssh:dev:agent" || wide.Target != target {
		t.Fatalf("WidePair(exec) = %v, %v", wide, ok)
	}
	if _, ok := WidePair(wide); ok {
		t.Fatal("base box pair should have no broader pair")
	}
	sftp := grantval.Pair{Permission: "ssh:dev:agent:sftp", Target: target}
	if base, ok := WidePair(sftp); !ok || base != wide {
		t.Fatalf("WidePair(sftp) = %v, %v", base, ok)
	}
}
