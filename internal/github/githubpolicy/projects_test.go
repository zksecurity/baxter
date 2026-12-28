package githubpolicy

import (
	"errors"
	"testing"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

func TestParseProjectTarget(t *testing.T) {
	good := map[string]grantval.Target{
		"Acme/1":            {Kind: grantval.TargetProject, Owner: "acme", ProjectNumber: 1},
		"octo-cat/42":       {Kind: grantval.TargetProject, Owner: "octo-cat", ProjectNumber: 42},
		"a/2147483647":      {Kind: grantval.TargetProject, Owner: "a", ProjectNumber: 2147483647},
		"ACME-ORG/12345678": {Kind: grantval.TargetProject, Owner: "acme-org", ProjectNumber: 12345678},
	}
	for raw, want := range good {
		got, err := ParsePairTarget(PermProjectsRead, raw)
		if err != nil || got != want {
			t.Errorf("ParsePairTarget(%q) = %+v, %v; want %+v", raw, got, err, want)
		}
		if got.String() != want.String() {
			t.Errorf("String(%q) = %q", raw, got.String())
		}
	}
	bad := map[string]TargetReason{
		"":                TargetReasonInvalid,
		"acme":            TargetReasonProjectFormat,
		"acme/1/2":        TargetReasonProjectFormat,
		"acme/0":          TargetReasonInvalidProjectNumber,
		"acme/01":         TargetReasonInvalidProjectNumber,
		"acme/-1":         TargetReasonInvalidProjectNumber,
		"acme/+1":         TargetReasonInvalidProjectNumber,
		"acme/*":          TargetReasonInvalidProjectNumber,
		"acme/x":          TargetReasonInvalidProjectNumber,
		"acme/2147483648": TargetReasonInvalidProjectNumber,
		"-acme/1":         TargetReasonInvalidOwner,
		"ac_me/1":         TargetReasonInvalidOwner,
		"acme/1@main":     TargetReasonInvalidProjectNumber,
		"acme/1 x":        TargetReasonInvalid,
	}
	for raw, reason := range bad {
		_, err := ParsePairTarget(PermProjectsWrite, raw)
		var te *TargetError
		if !errors.As(err, &te) || te.Reason != reason || !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("ParsePairTarget(%q) error = %v; want reason %s", raw, err, reason)
		}
	}
}

func TestProjectPermissionsAreNotRepositoryPermissions(t *testing.T) {
	for _, perm := range []string{PermProjectsRead, PermProjectsWrite} {
		if IsPermission(perm) || IsConcretePermission(perm) || IsReadPermission(perm) {
			t.Errorf("%s is treated as a repository permission", perm)
		}
		if !IsProjectPermission(perm) {
			t.Errorf("%s is not a project permission", perm)
		}
	}
	// A repository target is not a project target.
	if _, err := ParsePairTarget(PermProjectsRead, "acme/widgets"); err == nil {
		t.Fatal("a repository name parsed as a project target")
	}
}

func TestCoversProjects(t *testing.T) {
	pair := func(perm, target string) grantval.Pair {
		t.Helper()
		tg, err := ParsePairTarget(perm, target)
		if err != nil {
			t.Fatal(err)
		}
		return grantval.Pair{Permission: perm, Target: tg}
	}
	cases := []struct {
		held, req grantval.Pair
		want      bool
	}{
		{pair(PermProjectsWrite, "acme/1"), pair(PermProjectsRead, "acme/1"), false},
		{pair(PermProjectsWrite, "acme/1"), pair(PermProjectsWrite, "Acme/1"), true},
		{pair(PermProjectsRead, "acme/1"), pair(PermProjectsRead, "acme/1"), true},
		{pair(PermProjectsRead, "acme/1"), pair(PermProjectsWrite, "acme/1"), false},
		{pair(PermProjectsWrite, "acme/1"), pair(PermProjectsRead, "acme/2"), false},
		{pair(PermProjectsWrite, "acme/1"), pair(PermProjectsRead, "other/1"), false},
		// A repository grant never covers a project, nor the reverse.
		{pair(PermIssuesWrite, "acme/widgets"), pair(PermProjectsRead, "acme/1"), false},
		{pair(PermProjectsWrite, "acme/1"), pair(PermIssuesRead, "acme/widgets"), false},
	}
	for _, tc := range cases {
		if got := Covers(tc.held, tc.req); got != tc.want {
			t.Errorf("Covers(%s, %s) = %v, want %v", tc.held, tc.req, got, tc.want)
		}
	}
}
