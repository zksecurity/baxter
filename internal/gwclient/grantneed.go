package gwclient

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/auditlog/logpolicy"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// maxGrantNeeds bounds the missing pairs gw prints from one Baxter error.
const maxGrantNeeds = 16

// Check the operation identifiers before displaying advice from the gateway.
func sanitizeGrantNeeds(in []GrantNeed) []GrantNeed {
	var out []GrantNeed
	for _, n := range in {
		if len(out) >= maxGrantNeeds {
			break
		}
		if !isValidGrantNeed(n) {
			continue
		}
		out = append(out, n)
	}
	return out
}

func isValidGrantNeed(n GrantNeed) bool {
	if _, err := grants.ParsePair(n.Permission, n.Target, nil); err != nil {
		return false
	}
	return true
}

func formatGrantHintNeeds(needs []GrantNeed) string {
	var out []string
	for _, n := range needs {
		text := n.Ask.Text()
		if n.Permission == logpolicy.PermLogs && n.Target != "" && n.Ask == grantval.AskPolicy {
			text += fmt.Sprintf(`. To request this agent's log only, use allow() :- request("baxter.logs", %q).`, n.Target)
		}
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return strings.Join(out, ". ")
}

func (e *RemoteAPIError) isMissingGrant() bool {
	return e != nil && e.Status == http.StatusForbidden && e.Code == errcode.GrantMissing
}

// grantHint returns the advice for the pairs a grant_missing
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
