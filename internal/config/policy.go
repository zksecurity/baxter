package config

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/config/cfgval"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// validatePolicies refuses a configuration with a Datalog policy that does not work. The
// error quotes the policy, so that it is easy to find: a policy holds no secrets.
func (c *Config) validatePolicies() error {
	c.expandedPolicies = nil
	for _, name := range slices.Sorted(maps.Keys(c.Clients)) {
		policy := c.Clients[name].Policy
		if policy == "" {
			continue
		}
		program, err := c.Library.Expand(policy)
		if err == nil {
			err = convscope.Check(program)
		}
		if err != nil {
			return fmt.Errorf("config: clients.%s.policy: %w", name, err)
		}
		if program != policy {
			if c.expandedPolicies == nil {
				c.expandedPolicies = make(map[string]string)
			}
			c.expandedPolicies[name] = program
		}
		// Without a model, these rules could never decide anything.
		if convscope.NeedsModel(program) && c.PolicyAgent == nil {
			return fmt.Errorf("config: clients.%s.policy: auto() needs a model configured under policy-agent", name)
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
	if program, ok := c.expandedPolicies[client]; ok {
		return program
	}
	return c.Clients[client].Policy
}

// The owner is the value of the unique OIDC username claim, or sub by default.
// Match it exactly. In particular, it is never a group or a list of principals.
func validateOwner(owner string) error {
	if owner == "" {
		return cfgval.Required("owner")
	}
	if !utf8.ValidString(owner) || strings.TrimSpace(owner) != owner || strings.IndexFunc(owner, unicode.IsControl) >= 0 {
		err := fmt.Errorf("config: owner must be one username without padding or control characters")
		return cfgval.Check(err.Error(), err)
	}
	return nil
}

// IsOwner checks the single authenticated username selected by the operator.
func (c *Config) IsOwner(username string) bool {
	return c != nil && c.Owner != "" && c.Owner == username
}

func (c *Config) PolicyApprover(client, username string, _ []string) bool {
	return c.IsOwner(username) && convscope.AllowsApproval(c.ClientPolicy(client))
}

func (c *Config) policyCeiling(client string, enabled bool, username string) []RuleSummary {
	if !enabled || username != "" && !c.IsOwner(username) {
		return nil
	}
	return []RuleSummary{{Permission: "what the policy of " + client + " allows"}}
}

func (c *Config) intentsByPolicy(client, username string, _ []string) (AutoPolicy, bool) {
	if c.Decider == nil || !c.IsOwner(username) || !convscope.NeedsModel(c.ClientPolicy(client)) {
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
		return c.policyCeiling(client, convscope.AllowsApproval(policy), username)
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
