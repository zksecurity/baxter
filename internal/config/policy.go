package config

import (
	"fmt"
	"maps"
	"slices"

	"github.com/zksecurity/baxter/internal/convscope"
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
