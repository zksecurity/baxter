package cloudflare

import (
	"fmt"
	"strings"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

const (
	// PermissionPrefix starts every Cloudflare permission: cloudflare:<scope>.
	PermissionPrefix = "cloudflare:"
	// AccountTarget is the target for an account-level token.
	AccountTarget = "account"
	// maxZoneName is the longest DNS name.
	maxZoneName = 253
)

// IsPermission reports whether perm is in the Cloudflare namespace.
func IsPermission(perm string) bool {
	return strings.HasPrefix(perm, PermissionPrefix)
}

// ParsePermission returns the scope named by `cloudflare:<scope>`. When
// scopes is non-nil the scope must be one of them.
func ParsePermission(perm string, scopes map[string]struct{}) (string, error) {
	scope, ok := strings.CutPrefix(perm, PermissionPrefix)
	if !ok || !reScopeName.MatchString(scope) {
		return "", fmt.Errorf("invalid cloudflare permission %q (want cloudflare:<scope>)", perm)
	}
	if scopes != nil {
		if _, ok := scopes[scope]; !ok {
			return "", fmt.Errorf("unknown cloudflare scope %q", scope)
		}
	}
	return scope, nil
}

// ValidateScope validates a Cloudflare permission against the grant catalog.
func ValidateScope(perm string, cat *grantval.Catalog) error {
	_, err := ParsePermission(perm, catalogScopes(cat))
	return err
}

// ParsePair validates and canonicalizes a Cloudflare grant pair.
func ParsePair(perm, rawTarget string, cat *grantval.Catalog) (grantval.Pair, error) {
	if err := ValidateScope(perm, cat); err != nil {
		return grantval.Pair{}, err
	}
	target, err := ParseTarget(rawTarget)
	if err != nil {
		return grantval.Pair{}, fmt.Errorf("permission %q: %w", perm, err)
	}
	return grantval.Pair{Permission: perm, Target: grantval.Target{Kind: grantval.TargetCloudflare, Cloudflare: target}}, nil
}

// catalogScopes returns nil for syntax-only checks. A catalog with no
// Cloudflare configuration rejects every scope.
func catalogScopes(cat *grantval.Catalog) map[string]struct{} {
	if cat == nil {
		return nil
	}
	if cat.CloudflareScopes == nil {
		return map[string]struct{}{}
	}
	return cat.CloudflareScopes
}

// ParseTarget canonicalizes a Cloudflare target: "account" or a zone name.
// Zone names are lowercased and a trailing dot is dropped. Wildcards are
// refused.
func ParseTarget(raw string) (string, error) {
	t := strings.ToLower(strings.TrimSuffix(raw, "."))
	if t == AccountTarget {
		return t, nil
	}
	if !validZoneName(t) {
		return "", fmt.Errorf("invalid cloudflare target %q (want %q or a zone name such as example.com)", raw, AccountTarget)
	}
	return t, nil
}

// validZoneName accepts lowercase LDH names with at least two labels.
func validZoneName(s string) bool {
	if s == "" || len(s) > maxZoneName {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
