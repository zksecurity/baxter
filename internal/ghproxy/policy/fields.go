package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
)

// Read projections intentionally avoid unrestricted schema edges. Fields
// below are keyed by their schema parent and name, regardless of aliases.
var fieldsByType = map[string]string{
	"Repository":                          "id databaseId name nameWithOwner description url sshUrl homepageUrl isPrivate isArchived isFork isEmpty isInOrganization visibility stargazerCount forkCount hasIssuesEnabled hasWikiEnabled hasDiscussionsEnabled hasProjectsEnabled viewerPermission mergeCommitAllowed rebaseMergeAllowed squashMergeAllowed defaultBranchRef owner parent issue issues pullRequest pullRequests release",
	"Release":                             "databaseId isDraft",
	"RepositoryOwner":                     "id login",
	"User":                                "id login name databaseId",
	"Bot":                                 "id login",
	"Organization":                        "id login",
	"Team":                                "organization name slug",
	"Actor":                               "login",
	"Ref":                                 "name",
	"Issue":                               "id number url state stateReason createdAt updatedAt closedAt closed title body author milestone assignees labels reactionGroups comments issueType parent subIssues subIssuesSummary blockedBy blocking projectItems projectCards repository isPinned closedByPullRequestsReferences",
	"PullRequest":                         "id number url state createdAt updatedAt closedAt closed mergedAt merged title body author autoMergeRequest isDraft maintainerCanModify mergeable mergeStateStatus additions deletions commits baseRefName headRefName headRepositoryOwner headRepository isCrossRepository reviewRequests reviews assignees assignedActors labels projectCards projectItems milestone comments reactionGroups baseRefOid headRefOid fullDatabaseId changedFiles files reviewDecision latestReviews mergedBy mergeCommit potentialMergeCommit closingIssuesReferences repository",
	"IssueConnection":                     "nodes totalCount pageInfo",
	"PullRequestConnection":               "nodes totalCount pageInfo",
	"PageInfo":                            "hasNextPage endCursor",
	"UserConnection":                      "nodes totalCount",
	"AssigneeConnection":                  "nodes totalCount",
	"LabelConnection":                     "nodes totalCount",
	"Label":                               "id name description color",
	"Milestone":                           "number title description dueOn",
	"ReactionGroup":                       "content users",
	"ReactingUserConnection":              "totalCount",
	"IssueCommentConnection":              "nodes pageInfo totalCount",
	"IssueComment":                        "id author authorAssociation body createdAt includesCreatedEdit isMinimized minimizedReason reactionGroups url viewerDidAuthor",
	"IssueType":                           "id name description color",
	"SubIssuesSummary":                    "total completed percentCompleted",
	"ProjectCardConnection":               "nodes totalCount",
	"ProjectCard":                         "project column",
	"Project":                             "name",
	"ProjectColumn":                       "name",
	"ProjectV2ItemConnection":             "nodes totalCount pageInfo",
	"ProjectV2Item":                       "id project fieldValueByName",
	"ProjectV2":                           "id title",
	"ProjectV2ItemFieldSingleSelectValue": "optionId name",
	"AutoMergeRequest":                    "authorEmail commitBody commitHeadline mergeMethod enabledAt enabledBy",
	"ReviewRequestConnection":             "nodes",
	"ReviewRequest":                       "requestedReviewer",
	"PullRequestReviewConnection":         "nodes totalCount pageInfo",
	"PullRequestReview":                   "id author authorAssociation submittedAt body state commit reactionGroups includesCreatedEdit url",
	"PullRequestCommitConnection":         "nodes totalCount",
	"PullRequestCommit":                   "commit",
	"Commit":                              "oid statusCheckRollup messageHeadline messageBody authoredDate committedDate authors",
	"GitActorConnection":                  "nodes",
	"GitActor":                            "name email user",
	"PullRequestChangedFileConnection":    "nodes",
	"PullRequestChangedFile":              "path additions deletions changeType",
	"StatusCheckRollup":                   "contexts",
	"StatusCheckRollupContextConnection":  "nodes pageInfo",
	"StatusContext":                       "context state targetUrl createdAt description",
	"CheckRun":                            "name checkSuite status conclusion startedAt completedAt detailsUrl",
	"CheckSuite":                          "workflowRun",
	"WorkflowRun":                         "workflow",
	"Workflow":                            "name",
}

type fieldKey struct{ parent, name string }

var relatedFields = map[fieldKey]RelatedScope{
	{"Repository", "parent"}:                    ForkParent,
	{"Issue", "parent"}:                         LinkedIssues,
	{"Issue", "subIssues"}:                      LinkedIssues,
	{"Issue", "subIssuesSummary"}:               LinkedIssues,
	{"Issue", "blockedBy"}:                      LinkedIssues,
	{"Issue", "blocking"}:                       LinkedIssues,
	{"Issue", "repository"}:                     LinkedIssues,
	{"Issue", "projectItems"}:                   Projects,
	{"Issue", "projectCards"}:                   Projects,
	{"Issue", "closedByPullRequestsReferences"}: LinkedPullRequests,
	{"PullRequest", "closingIssuesReferences"}:  LinkedIssues,
	{"PullRequest", "repository"}:               LinkedPullRequests,
	{"PullRequest", "projectItems"}:             Projects,
	{"PullRequest", "projectCards"}:             Projects,
	{"PullRequest", "headRepository"}:           HeadRepository,
	{"Commit", "statusCheckRollup"}:             StatusChecks,
}

// linkedPermissions lists the permission each linked item needs on its own
// repository.
var linkedPermissions = map[RelatedScope]string{
	LinkedIssues:       githubpolicy.PermIssuesRead,
	LinkedPullRequests: githubpolicy.PermPullRequestsRead,
}

// linkedPageSizes lists the page size gh requests for each linked connection.
// Baxter removes unreadable items after GitHub has sorted and paged them, so
// any other argument could show how many there are, their state or their place.
// A linked connection missing here is refused.
var linkedPageSizes = map[fieldKey]int{
	{"Issue", "subIssues"}:                      100,
	{"Issue", "blockedBy"}:                      50,
	{"Issue", "blocking"}:                       50,
	{"Issue", "closedByPullRequestsReferences"}: 100,
	{"PullRequest", "closingIssuesReferences"}:  100,
}

// via is the field that led to this selection, empty for the root
// repository. Some types expose fewer fields on some paths.
func (p *GraphQL) walk(schema *ast.Schema, set ast.SelectionSet, parents []string, vars map[string]any, via fieldKey) error {
	for _, sel := range set {
		switch s := sel.(type) {
		case *ast.Field:
			typ := s.ObjectDefinition.Name
			fields := fieldsByType[typ]
			switch {
			case typ == "Repository" && via == (fieldKey{"PullRequest", "repository"}):
				// A pull request names its repository, but does not describe it.
				fields = "id name nameWithOwner owner"
			case typ == "User" && via == (fieldKey{"PullRequest", "headRepositoryOwner"}):
				// The owner is part of the pull request, unlike the head
				// repository, which needs its own contents grant.
				fields = "id login name"
			case typ == "Repository" && via != (fieldKey{}):
				fields = "id databaseId name nameWithOwner owner sshUrl hasIssuesEnabled description hasWikiEnabled viewerPermission defaultBranchRef"
			case typ == "Commit" && via.parent != "PullRequestCommit":
				// Only the commits of a pull request are part of it. A merge
				// or reviewed commit is named, but not described.
				fields = "oid statusCheckRollup"
			}
			if s.Name != "__typename" && !slices.Contains(strings.Fields(fields), s.Name) {
				return &UnmappedFieldError{Type: typ, Field: s.Definition.Name}
			}
			args := s.ArgumentMap(vars)
			for _, name := range []string{"first", "last"} {
				if size, ok := args[name]; ok && !positiveGraphInt(size, maxGraphPageSize) {
					return ErrInvalid
				}
			}
			scope := relatedFields[fieldKey{typ, s.Name}]
			// Of the linked fields, only connections take arguments.
			if linkedPermissions[scope] != "" && len(s.Definition.Arguments) != 0 {
				size := linkedPageSizes[fieldKey{typ, s.Name}]
				if len(s.Arguments) != 1 || fmt.Sprint(args["first"]) != fmt.Sprint(size) {
					return &LinkedArgumentsError{Type: typ, Field: s.Definition.Name, First: size}
				}
			}
			if scope != "" && !slices.Contains(p.Related, scope) {
				p.Related = append(p.Related, scope)
			}
			if len(s.SelectionSet) != 0 {
				types := scopedObjectTypes(schema, s.Definition.Type.Name())
				if len(types) == 0 {
					return ErrUnmapped
				}
				if err := p.walk(schema, s.SelectionSet, types, vars, fieldKey{typ, s.Name}); err != nil {
					return err
				}
			}
		case *ast.FragmentSpread:
			types := narrowObjectTypes(schema, parents, s.Definition.TypeCondition)
			if len(types) == 0 {
				return ErrUnmapped
			}
			if err := p.walk(schema, s.Definition.SelectionSet, types, vars, via); err != nil {
				return err
			}
		case *ast.InlineFragment:
			types := narrowObjectTypes(schema, parents, s.TypeCondition)
			if len(types) == 0 {
				return ErrUnmapped
			}
			if err := p.walk(schema, s.SelectionSet, types, vars, via); err != nil {
				return err
			}
		}
	}
	return nil
}

// scopedObjectTypes admits abstract fields only if all their concrete types
// have a scope that follows from the enclosing field. Repository-bearing
// objects need their explicit repository evidence and cannot arrive via an
// abstract field.
func scopedObjectTypes(schema *ast.Schema, name string) []string {
	def := schema.Types[name]
	if def == nil {
		return nil
	}
	if def.Kind == ast.Object {
		return []string{name}
	}
	var types []string
	for _, concrete := range schema.GetPossibleTypes(def) {
		switch concrete.Name {
		case "Issue", "PullRequest", "Repository":
			return nil
		}
		if concrete.Kind != ast.Object {
			return nil
		}
		types = append(types, concrete.Name)
	}
	return types
}

func narrowObjectTypes(schema *ast.Schema, parents []string, condition string) []string {
	if condition == "" {
		return parents
	}
	types := scopedObjectTypes(schema, condition)
	for _, name := range types {
		if !slices.Contains(parents, name) {
			return nil
		}
	}
	return types
}
