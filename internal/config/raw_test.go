package config

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func TestRawSecretConfig(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		valid        bool
	}{
		{"raw only", "    raw: true\n", true},
		{"raw and forwarding", "    raw: true\n    destinations: [https://api.example.com]\n    inject: {header: 'Authorization: Bearer {}'}\n", true},
		{"raw off", "    raw: false\n", false},
		{"invalid flag", "    raw: 'private-test-canary'\n", false},
		{"duplicate flag", "    raw: true\n    raw: false\n", false},
		{"inject without forwarding", "    raw: true\n    inject: {}\n", false},
		{"upstream CA without forwarding", "    raw: true\n    upstream-ca: invalid\n", false},
		{"destination CAs without forwarding", "    raw: true\n    destination-cas: {}\n", false},
		{"upgrade without forwarding", "    raw: true\n    upgrade: false\n", false},
		{"forwarding without injection", "    raw: true\n    destinations: [https://api.example.com]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseStrict(configWithSecretsYAML(t, "secrets:\n  example-api:\n    value: private-test-canary\n"+tc.fields))
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t, returned %v", tc.valid, err)
			}
			if err != nil && strings.Contains(err.Error(), "private-test-canary") {
				t.Fatal("configuration error disclosed a secret")
			}
			if tc.valid && !cfg.Secrets["example-api"].Raw {
				t.Fatal("raw opt-in was not decoded")
			}
		})
	}
}

func TestRawSecretValueValidation(t *testing.T) {
	const canary = "private-raw-canary"
	atLimit := canary + strings.Repeat("x", secretpolicy.MaxRawValueBytes-len(canary))
	for _, tc := range []struct {
		name, yamlValue, wantError string
	}{
		{"at limit", atLimit, ""},
		{"too large", atLimit + "x", "exceeds 64 KiB"},
		{"not UTF-8", "!!binary /w==", "must be valid UTF-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseStrict(configWithSecretsYAML(t, "secrets:\n  example-api:\n    raw: true\n    value: "+tc.yamlValue+"\n"))
			if tc.wantError == "" {
				if err != nil || cfg.Secrets["example-api"].Value.Len() != secretpolicy.MaxRawValueBytes {
					t.Fatal("configuration rejected or changed a valid 64 KiB raw value")
				}
				return
			}
			if err == nil || !strings.Contains(errCauseText(err), "secrets.example-api.value") ||
				!strings.Contains(errCauseText(err), tc.wantError) || strings.Contains(err.Error(), canary) || strings.Contains(errCauseText(err), canary) {
				t.Fatalf("invalid raw value was not rejected with a safe configuration error: %v (cause: %s)", err, errCauseText(err))
			}
		})
	}
}
