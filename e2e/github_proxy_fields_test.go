//go:build e2e

package e2e_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// ghJSONFields returns the fields gh itself lists for a command, so that a
// field added by a new gh is tested without an update here.
func ghJSONFields(t *testing.T, run func(...string) commandResult, command ...string) []string {
	t.Helper()
	got := run(append(command, "--json")...)
	_, list, ok := strings.Cut(got.err, "comma-separated fields for `--json`:\n")
	fields := strings.Fields(list)
	if !ok || !slices.Contains(fields, "number") || !slices.Contains(fields, "title") {
		t.Fatalf("gh %v did not list its fields: %+v", command, got)
	}
	return fields
}

// scopedFields runs with read grants for the issues and pull requests of
// Acme/widgets only.
func scopedFields(t *testing.T, run func(...string) commandResult) {
	const repo = "Acme/widgets"
	values := map[string]struct{ jq, want string }{
		"baseRefOid":                     {".baseRefOid", strings.Repeat("b", 40)},
		"headRefOid":                     {".headRefOid", strings.Repeat("a", 40)},
		"fullDatabaseId":                 {".fullDatabaseId", "4200000000"},
		"changedFiles":                   {".changedFiles", "1"},
		"files":                          {`.files[] | "\(.path) +\(.additions) -\(.deletions) \(.changeType // "ADDED")"`, "docs/new.md +3 -1 ADDED"},
		"commits":                        {`.commits[] | "\(.oid) \(.messageHeadline)/\(.messageBody) \(.authoredDate) \(.committedDate) \(.authors[0] | "\(.name) \(.email) \(.login) \(.id)")"`, strings.Repeat("a", 40) + " Headline/Details 2025-01-02T03:04:05Z 2025-01-02T03:04:06Z Octo octo@example.com octo U1"},
		"latestReviews":                  {`.latestReviews[] | "\(.author.login) \(.state) \(.body)"`, "octo APPROVED Good"},
		"reviewDecision":                 {".reviewDecision", "APPROVED"},
		"mergedBy":                       {".mergedBy.login", "octo"},
		"mergeCommit":                    {".mergeCommit.oid", strings.Repeat("c", 40)},
		"potentialMergeCommit":           {".potentialMergeCommit.oid", strings.Repeat("d", 40)},
		"closingIssuesReferences":        {`.closingIssuesReferences[] | "\(.number) \(.url) \(.repository.owner.login)/\(.repository.name)"`, "7 https://github.com/Acme/widgets/issues/7 Acme/widgets"},
		"closedByPullRequestsReferences": {`.closedByPullRequestsReferences[] | "\(.number) \(.url) \(.repository.owner.login)/\(.repository.name)"`, "42 https://github.com/Acme/widgets/pull/42 Acme/widgets"},
		"isPinned":                       {".isPinned", "true"},
	}
	for _, tc := range []struct{ kind, number string }{{"pr", "42"}, {"issue", "7"}} {
		view := []string{tc.kind, "view", tc.number, "-R", repo}
		var supported []string
		for _, field := range ghJSONFields(t, run, view...) {
			t.Run(tc.kind+" view field "+field, func(t *testing.T) {
				args := append(slices.Clone(view), "--json", field)
				supported = append(supported, field)
				value, known := values[field]
				if known {
					args = append(args, "--jq", value.jq)
				}
				got := run(args...)
				if got.code != 0 || !known && !strings.Contains(got.out, `"`+field+`":`) || known && strings.TrimSpace(got.out) != value.want {
					t.Errorf("want %q, got %+v", value.want, got)
				}
			})
		}
		for _, args := range [][]string{view, {tc.kind, "list", "-R", repo}} {
			t.Run(tc.kind+" "+args[1]+" all fields", func(t *testing.T) {
				if got := run(append(slices.Clone(args), "--json", strings.Join(supported, ","))...); got.code != 0 || !strings.Contains(got.out, `"number":`+tc.number) {
					t.Errorf("got %+v", got)
				}
			})
		}
	}
	t.Run("refusal names the field", func(t *testing.T) {
		got := run("api", "graphql", "-f", `query={repository(owner:"Acme",name:"widgets"){pullRequest(number:42){clientAlias:timelineItems(first:1){totalCount}}}}`)
		if got.code == 0 || !strings.Contains(got.err, "This GitHub operation is not supported with scoped grants. Unsupported field: PullRequest.timelineItems.") || strings.Contains(got.err, "clientAlias") {
			t.Errorf("got %+v", got)
		}
	})
}

// scopedLinkedItems checks which linked items a read of an issue or pull
// request shows under each set of grants for the linked kind. It returns the
// replacement for grant.
func scopedLinkedItems(t *testing.T, run func(...string) commandResult, fixture *bearerFixture, item, field, permission, grant, other string, number int) string {
	const repo = "Acme/widgets"
	key, _, _ := strings.Cut(item, "(")
	native := key == "issue" && slices.Contains(ghJSONFields(t, run, "issue", "view", "7", "-R", repo), field)
	check := func(name string, want ...string) {
		t.Helper()
		list := strings.Join(want, ",")
		// gh 2.46 has neither field.
		got := run("api", "graphql", "-f", `query={repository(owner:"Acme",name:"widgets"){`+item+`{title `+field+`(first:100){totalCount nodes{id number url repository{id name owner{id login}}} pageInfo{hasNextPage endCursor}}}}}`,
			"--jq", `.data.repository.`+key+` | "\(.title)|\(.`+field+` | "\(.totalCount)|\([.nodes[] | "\(.number)@\(.repository.owner.login)/\(.repository.name)"] | join(","))|\(.pageInfo.hasNextPage)|\(.pageInfo.endCursor)")"`)
		if title, links, _ := strings.Cut(strings.TrimSpace(got.out), "|"); got.code != 0 || !strings.HasPrefix(title, "Fixture ") || links != fmt.Sprintf("%d|%s|false|null", len(want), list) {
			t.Errorf("%s with %s: want %q, got %+v", field, name, list, got)
		}
		if native {
			got := run("issue", "view", "7", "-R", repo, "--json", field, "--jq", `[.`+field+`[] | "\(.number)@\(.repository.owner.login)/\(.repository.name)"] | join(",")`)
			if got.code != 0 || strings.TrimSpace(got.out) != list {
				t.Errorf("native %s with %s: want %q, got %+v", field, name, list, got)
			}
		}
	}
	same, linked := fmt.Sprintf("%d@Acme/widgets", number), fmt.Sprintf("%d@Other/upstream", number+1)
	check("a grant for the same repository", same)
	otherGrant := fixture.grant(t, permission, other)
	check("grants for both repositories", same, linked)
	fixture.revoke(t, grant)
	check("a grant for the other repository", linked)
	fixture.revoke(t, otherGrant)
	check("no grant")
	return fixture.grant(t, permission, repo)
}
