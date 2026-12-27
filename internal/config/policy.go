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
		if convscope.NeedsModel(policy) && c.Decider == nil {
			return fmt.Errorf("config: clients.%s.policy: intent(...) needs a model, but there is no decider", name)
		}
	}
	return nil
}

// ClientPolicy returns the policy that decides everything about the agents of client, or "" if the
// rules under access: do.
func (c *Config) ClientPolicy(client string) string {
	if c == nil {
		return ""
	}
	return c.Clients[client].Policy
}

// PolicyApprover reports whether a person can approve something for client. For which requests,
// only the policy itself says, for each of them.
func (c *Config) PolicyApprover(client, username string, groups []string) bool {
	return MatchesPrincipals(convscope.Approvers(c.ClientPolicy(client)), username, groups)
}

// policyCeiling stands for all that a policy lets the people in it give, if username is one of them. An
// empty username is for any of them.
func policyCeiling(client string, people []string, username string, groups []string) []RuleSummary {
	if len(people) == 0 || username != "" && !MatchesPrincipals(people, username, groups) {
		return nil
	}
	return []RuleSummary{{Permission: "what the policy of " + client + " allows"}}
}

// intentsByPolicy says how to decide from an intent that a person approved, if the policy of
// client has an intent(...) for that person.
func (c *Config) intentsByPolicy(client, username string, groups []string) (AutoPolicy, bool) {
	if c.Decider == nil || !MatchesPrincipals(convscope.IntentApprovers(c.ClientPolicy(client)), username, groups) {
		return AutoPolicy{}, false
	}
	return AutoPolicy{
		Group: "policy", Rule: "intent", Method: AutoMethodAuto, Fallback: AutoFallbackRefuse,
		MaxCallsPerMinute: c.Decider.EffectiveMaxCallsPerMinute(),
		ApprovalCache:     c.Decider.EffectiveApprovalCache(),
		DenialCache:       c.Decider.EffectiveDenialCache(),
	}, true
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
	if policy := c.ClientPolicy(client); policy != "" {
		return policyCeiling(client, convscope.Approvers(policy), username, groups)
	}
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
