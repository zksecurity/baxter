package github

import (
	"errors"
	"strings"

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
)

// runTitlePerms returns the permissions on the run's repository, besides
// Actions, that its title takes. GitHub titles a run after the pull request
// or issue it is for. Only events known to have neither need nothing more.
func runTitlePerms(event string, headReadable bool) []string {
	switch event {
	case "issues":
		return []string{githubpolicy.PermIssuesRead}
	case "issue_comment": // also for comments on pull requests
		return []string{githubpolicy.PermIssuesRead, githubpolicy.PermPullRequestsRead}
	case "push", "create", "delete", "release", "schedule", "workflow_dispatch", "repository_dispatch":
		if headReadable {
			return nil
		}
	}
	return []string{githubpolicy.PermPullRequestsRead}
}

// hideRunTitle clears the title of a run of repository slug if the caller
// may not read it. A custom run-name is also the run's name, so that goes too.
func hideRunTitle(title, name *string, event string, headReadable bool, slug string, id int64, authorize policy.RelatedAuthorizer) error {
	for _, perm := range runTitlePerms(event, headReadable) {
		allowed := false
		if authorize != nil {
			target, err := githubpolicy.ParseRepoTarget(slug)
			if err != nil {
				return err
			}
			if allowed, err = authorize(grants.Pair{Permission: perm, Target: target}, id); err != nil {
				return err
			}
		}
		if !allowed {
			*title, *name = "", ""
			return nil
		}
	}
	return nil
}

// mayReadHead reports whether the caller of an operation on repository slug
// may see the head repository of a run or pull request. A fork takes
// github:contents:read on the fork.
func mayReadHead(head *ghRunRepo, slug string, id int64, authorize policy.RelatedAuthorizer) (bool, error) {
	if matchesRunRepo(head, id, slug) {
		return true, nil
	}
	if head == nil || head.ID <= 0 || authorize == nil {
		return false, nil
	}
	target, err := githubpolicy.ParseRepoTarget(head.FullName)
	if err != nil || strings.EqualFold(target.String(), slug) {
		return false, nil
	}
	return authorize(grants.Pair{Permission: githubpolicy.PermContentsRead, Target: target}, head.ID)
}

// relatedReads reports what else the caller of an operation on root may read.
// It never triggers a grant.
func (r *projectReader) relatedReads(root *credservice.AuthorizationResult, slug string) policy.RelatedAuthorizer {
	type read struct {
		pair grants.Pair
		id   int64
	}
	ctx := credservice.WithoutAutoDecide(credservice.WithKnownRepo(r.ctx, slug, root.RepoID))
	checked := make(map[read]bool)
	return func(pair grants.Pair, repoID int64) (bool, error) {
		key := read{pair, repoID}
		if allowed, ok := checked[key]; ok {
			return allowed, nil
		}
		auth, err := r.service.auth.Authorize(ctx, r.identity, pair)
		var missing *credservice.MissingGrantError
		var repoErr *credservice.RepositoryError
		if err != nil && !errors.As(err, &missing) && !errors.As(err, &repoErr) {
			return false, err
		}
		checked[key] = err == nil && auth.RepoID == repoID && auth.SessionID == root.SessionID
		if checked[key] {
			r.auths = append(r.auths, auth)
		}
		return checked[key], nil
	}
}
