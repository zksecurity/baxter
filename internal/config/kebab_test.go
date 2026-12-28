package config

import (
	"errors"
	"strings"
	"testing"
)

func TestSnakeCaseConfigKeysAreRefused(t *testing.T) {
	for _, test := range []struct {
		name, input, field, replacement string
	}{
		{"top level", "status_page: {}\n", "status_page", "status-page"},
		{"nested", "agent-identity:\n  ca_cert: encrypted\n", "ca_cert", "ca-cert"},
		{"policy agent", "policy-agent:\n  max_calls_per_minute: 10\n", "max_calls_per_minute", "max-calls-per-minute"},
		{"field below a repo slug", "github:\n  repos:\n    org/repo_with_underscores:\n      allowed_bases: [main]\n", "allowed_bases", "allowed-bases"},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte(test.input)
			_, strictErr := ParseStrict(raw)
			_, bootstrapErr := ParseBootstrapStatusPage(raw)
			_, startupErr := StartupLoadOptions(raw, LoadOptions{})
			for _, err := range []error{strictErr, bootstrapErr, startupErr} {
				var styleErr *YAMLKeyStyleError
				if !errors.As(err, &styleErr) || styleErr.Field != test.field ||
					!strings.Contains(err.Error(), "use \""+test.replacement+"\"") {
					t.Fatalf("want a key error naming %q and its replacement %q, got %v", test.field, test.replacement, err)
				}
			}
		})
	}
}
