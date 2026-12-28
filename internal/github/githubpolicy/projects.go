package githubpolicy

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// GitHub Projects (v2) permissions. A project belongs to a user or an
// organization, not to a repository, so their target is OWNER/NUMBER.
const (
	PermProjectsList    = "github:projects:list"
	PermProjectsResolve = "github:projects:resolve"
	PermProjectsRead    = "github:projects:read"
	PermProjectsWrite   = "github:projects:write"
)

// IsProjectPermission reports whether perm is one of the two GitHub project
// permissions.
func IsProjectPermission(perm string) bool {
	return perm == PermProjectsRead || perm == PermProjectsWrite
}

// MaxProjectNumber is the largest project number GitHub accepts (a GraphQL
// Int, as gh parses it).
const MaxProjectNumber = 2147483647

var reProjectNumber = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)

// ParseProjectNumber parses a canonical project number: decimal, no sign or
// leading zero, 1 to MaxProjectNumber.
func ParseProjectNumber(raw string) (int, bool) {
	if !reProjectNumber.MatchString(raw) {
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n > MaxProjectNumber {
		return 0, false
	}
	return int(n), true
}

// ValidOwnerLogin reports whether login is a valid GitHub user or
// organization login.
func ValidOwnerLogin(login string) bool {
	return reOwner.MatchString(login)
}

// ParseProjectTarget parses an `owner/number` project target into its
// canonical form: the owner lowercased (GitHub logins are case-insensitive).
func ParseProjectTarget(raw string) (grantval.Target, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalid, Value: raw}
	}
	owner, number, ok := strings.Cut(raw, "/")
	if !ok || strings.Contains(number, "/") {
		return grantval.Target{}, &TargetError{Reason: TargetReasonProjectFormat, Value: raw}
	}
	if !reOwner.MatchString(owner) {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalidOwner, Value: owner}
	}
	n, ok := ParseProjectNumber(number)
	if !ok {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalidProjectNumber, Value: number}
	}
	return grantval.Target{Kind: grantval.TargetProject, Owner: strings.ToLower(owner), ProjectNumber: n}, nil
}

// ProjectPair is the pair for perm on the project owner/number.
func ProjectPair(perm, owner string, number int) grantval.Pair {
	return grantval.Pair{Permission: perm, Target: grantval.Target{
		Kind: grantval.TargetProject, Owner: strings.ToLower(owner), ProjectNumber: number,
	}}
}

// coversProject reports whether a held project pair covers req: the same
// project and the same operation.
func coversProject(held, req grantval.Pair) bool {
	if held.Target.Kind != grantval.TargetProject || req.Target.Kind != grantval.TargetProject ||
		held.Target.Owner == "" || held.Target.ProjectNumber <= 0 ||
		held.Target.Owner != req.Target.Owner || held.Target.ProjectNumber != req.Target.ProjectNumber {
		return false
	}
	return IsProjectPermission(held.Permission) && held.Permission == req.Permission
}
