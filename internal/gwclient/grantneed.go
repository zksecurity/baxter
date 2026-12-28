package gwclient

import (
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

var reCapabilityHintName = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// maxGrantNeeds bounds the missing pairs gw prints from one Baxter error.
const maxGrantNeeds = 16

// sanitizeGrantNeeds keeps the missing pairs that are valid grant selectors,
// so a hint never prints anything Baxter would not accept as a pair. An
// alternative that is not a valid selector is dropped.
func sanitizeGrantNeeds(in []GrantNeed) []GrantNeed {
	var out []GrantNeed
	for _, n := range in {
		if len(out) >= maxGrantNeeds {
			break
		}
		if !isValidGrantNeed(n) {
			continue
		}
		if alt := n.Alternative; alt != nil {
			n.Alternative = nil
			if n.Refused && alt.Alternative == nil && !alt.Refused && isValidGrantNeed(*alt) {
				a := *alt
				n.Alternative = &a
			}
		}
		out = append(out, n)
	}
	return out
}

func isValidGrantNeed(n GrantNeed) bool {
	if n.Capability {
		if len(n.Permission) > 64 || !reCapabilityHintName.MatchString(n.Permission) {
			return false
		}
		if n.Target != "" {
			if _, err := githubpolicy.ParseRepoTarget(n.Target); err != nil {
				return false
			}
		}
		if n.MaxRedemptions < 0 || n.MaxRedemptions > math.MaxInt32 {
			return false
		}
		return true
	}
	if _, err := grants.ParsePair(n.Permission, n.Target, nil); err != nil {
		return false
	}
	if n.MaxRedemptions != 0 && (n.Permission != secretpolicy.PermTokenRaw || n.MaxRedemptions < 0 || n.MaxRedemptions > math.MaxInt32) {
		return false
	}
	return true
}

func formatGrantHintNeeds(needs []GrantNeed) string {
	var out []string
	for _, n := range needs {
		text := n.Ask.Text()
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return strings.Join(out, ". ")
}

func (e *RemoteAPIError) isMissingGrant() bool {
	return e != nil && e.Status == http.StatusForbidden && e.Code == errcode.GrantMissing
}

// grantHint returns the `gw add` command for the pairs a grant_missing
// denial names, or "" when Baxter named none.
func (e *RemoteAPIError) grantHint() string {
	if !e.isMissingGrant() {
		return ""
	}
	return formatGrantHintNeeds(sanitizeGrantNeeds(e.Need))
}

// withGrantHint appends the `gw add` hint of a grant_missing denial to its
// sanitized diagnostic. The hint is terminal-safe by construction and must
// not be sanitized again, which would double its escapes.
func withGrantHint(msg string, e *RemoteAPIError) string {
	if hint := e.grantHint(); hint != "" {
		return msg + "; " + hint
	}
	return msg
}

// MissingGrantError is a missing grant gw names together with the `gw add`
// command that requests it. It unwraps to the provider's sentinel (for
// example ErrHCloudGrant) so callers keep classifying it with errors.Is.
type MissingGrantError struct {
	Needs  []GrantNeed
	reason error
	detail string
}

// newMissingGrantError returns a MissingGrantError for reason naming needs.
// detail is appended to the reason's text and is sanitized here.
func newMissingGrantError(reason error, detail string, needs []GrantNeed) *MissingGrantError {
	return &MissingGrantError{Needs: sanitizeGrantNeeds(needs), reason: reason, detail: SanitizeDisplayText(detail)}
}

func (e *MissingGrantError) Error() string {
	msg := e.reason.Error() + e.detail
	if hint := formatGrantHintNeeds(e.Needs); hint != "" {
		msg += "; " + hint
	}
	return msg
}

func (e *MissingGrantError) Unwrap() error            { return e.reason }
func (e *MissingGrantError) hasRemediationHint() bool { return len(e.Needs) > 0 }
