package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/gwclient"
)

func TestCapsShowsClientPolicyWithoutInventingPermissions(t *testing.T) {
	var out bytes.Buffer
	const policy = `deny() :- request("sign.commit").`
	printCapabilities(&out, gwclient.CapabilitiesResponse{Policy: policy})
	if !strings.Contains(out.String(), policy) || strings.Contains(out.String(), "sign_commit_refused") {
		t.Fatal(out.String())
	}
}
