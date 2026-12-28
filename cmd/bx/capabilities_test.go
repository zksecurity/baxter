package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCLICapabilitiesAndPerClientPolicy(t *testing.T) {
	cg := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if code, _, errOut := cg.execCLI(t, t.Context(), dir, true, "", "init"); code != exitOK {
		t.Fatal(errOut)
	}
	for _, full := range []bool{false, true} {
		args := []string{"caps"}
		if full {
			args = append(args, "--full")
		}
		code, text, e := cg.execCLI(t, t.Context(), dir, false, "", args...)
		if code != exitOK || !strings.Contains(text, "policy:") || !strings.Contains(text, `approval() :- request("sign.commit").`) {
			t.Fatalf("client policy: %s %s", text, e)
		}
		code, raw, e := cg.execCLI(t, t.Context(), dir, false, "", append(args, "--json")...)
		var result map[string]any
		if code != exitOK || json.Unmarshal([]byte(raw), &result) != nil || result["client"] != "cli-client" || !strings.Contains(result["policy"].(string), "gh.read") {
			t.Fatalf("caps JSON: %s %s", raw, e)
		}
		for _, legacy := range []string{"credential_groups", "permissions", "standing", "capabilities"} {
			if _, ok := result[legacy]; ok {
				t.Errorf("legacy field %s", legacy)
			}
		}
		if _, exists := result["principal_id"]; exists != full {
			t.Errorf("principal ID visible: %t full: %t", exists, full)
		}
	}
}
