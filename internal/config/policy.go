package config

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// validatePolicies refuses a configuration with a Datalog policy that does not work. The
// error quotes the policy, so that it is easy to find: a policy holds no secrets.
func (c *Config) validatePolicies() error {
	for _, name := range slices.Sorted(maps.Keys(c.Clients)) {
		policy := c.Clients[name].Policy
		if policy == "" {
			continue
		}
		if err := convscope.Check(policy); err != nil {
			return fmt.Errorf("config: clients.%s.policy: %w", name, err)
		}
		// Without a model, these rules could never decide anything.
		if rule := convscope.NeedsModel(policy); rule != "" && c.Decider == nil {
			return fmt.Errorf("config: clients.%s.policy: %s needs a model, but there is no decider", name, rule)
		}
	}
	return nil
}

// What a person approves with a policy of an agent can only give what this person could also
// approve one by one. The following tell what that is. Automatic decisions have rules of their
// own, see AutoCeilingForApprover.

// manualPaths are the access rules of client that a person has to approve.
func (c *Config) manualPaths(client string) []accessPath {
	return slices.DeleteFunc(slices.Clone(c.clientPaths(client)), func(p accessPath) bool {
		return p.entry.None || len(p.entry.Principals) == 0
	})
}

// PolicyCeiling returns the rules within which a policy of an agent can give access. With an
// empty username it is for any approver.
func (c *Config) PolicyCeiling(client, username string, groups []string) []RuleSummary {
	var out []RuleSummary
	for _, p := range c.manualPaths(client) {
		if username != "" && !MatchesPrincipals(p.entry.Principals, username, groups) {
			continue
		}
		for _, r := range c.rulesForGroup(p.group) {
			out = append(out, RuleSummary{Permission: r.Permission, Target: r.Target})
		}
	}
	return sortedRules(out)
}

// PolicyCanAdmitGitPush is AutoCanAdmitGitPush for a policy that a person approved.
func (c *Config) PolicyCanAdmitGitPush(client, owner, repo, username string, groups []string) bool {
	slug := strings.ToLower(owner) + "/" + strings.ToLower(repo)
	for _, p := range c.manualPaths(client) {
		if username == "" || !MatchesPrincipals(p.entry.Principals, username, groups) {
			continue
		}
		if slices.ContainsFunc(c.rulesForGroup(p.group), func(r CredentialRule) bool { return pushesTo(r, slug) }) {
			return true
		}
	}
	return false
}

func pushesTo(r CredentialRule, slug string) bool {
	return r.Permission == githubpolicy.PermContentsWrite && r.Capability == "" &&
		(r.RepoRule.RepoPattern == "" || r.RepoRule.RepoPattern == "*" || grantval.MatchGlobNoSep(r.RepoRule.RepoPattern, slug))
}

// sortedRules sorts rules and drops the ones that are there twice.
func sortedRules(rules []RuleSummary) []RuleSummary {
	slices.SortFunc(rules, func(a, b RuleSummary) int {
		return cmp.Or(strings.Compare(a.Permission, b.Permission), strings.Compare(a.Target, b.Target))
	})
	return slices.Compact(rules)
}
