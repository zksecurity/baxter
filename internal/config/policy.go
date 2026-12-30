package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/config/cfgval"

	"github.com/zksecurity/baxter/internal/convscope"
)

// validatePolicies refuses a configuration with a Datalog policy that does not work. The
// error quotes the policy, so that it is easy to find: a policy holds no secrets.
func (c *Config) validatePolicies() error {
	c.expandedPolicies = nil
	for _, name := range slices.Sorted(maps.Keys(c.Clients)) {
		client := c.Clients[name]
		if !validGuidance(client.Guidance) {
			return fmt.Errorf("config: clients.%s.guidance must be plain text of at most %d bytes", name, maxDeciderPromptBytes)
		}
		policy := client.Policy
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
		if !convscope.NeedsModel(program) {
			continue
		}
		if c.PolicyAgent == nil {
			return fmt.Errorf("config: clients.%s.policy: auto() needs a model configured under policy-agent", name)
		}
		if !c.PolicyAgent.Intents && !c.HasConversation(name) {
			return fmt.Errorf("config: clients.%s.policy: auto() needs a source of user instructions for this client", name)
		}
	}
	return nil
}

func validGuidance(text string) bool {
	if len(text) > maxDeciderPromptBytes || !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
	}
	return true
}

// ClientPolicy returns the expanded Datalog program. An empty program gives no access.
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

// Direct messages and T3 conversations are independent inputs to one policy agent.
func (c *Config) HasIntentApprover(client string) bool {
	return c != nil && c.Owner != "" && c.PolicyAgent != nil && c.PolicyAgent.Intents && convscope.NeedsModel(c.ClientPolicy(client))
}
func (c *Config) CanApproveIntent(username string, _ []string, client string) bool {
	return c.IsOwner(username) && c.HasIntentApprover(client)
}
func (c *Config) AutoCeiling(client string) []RuleSummary {
	return c.policyCeiling(client, c.HasIntentApprover(client), "")
}
func (c *Config) AutoCeilingForApprover(client, username string, _ []string) []RuleSummary {
	return c.policyCeiling(client, c.HasIntentApprover(client), username)
}
func (c *Config) PolicyCeiling(client, username string, _ []string) []RuleSummary {
	return c.policyCeiling(client, convscope.AllowsApproval(c.ClientPolicy(client)), username)
}
func IntersectCeilings(approved, current []RuleSummary) []RuleSummary {
	var out []RuleSummary
	for _, r := range current {
		if slices.Contains(approved, r) {
			out = append(out, r)
		}
	}
	return out
}

type RuleSummary struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
}
