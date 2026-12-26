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
	check := func(path, policy string) error {
		if policy == "" {
			return nil
		}
		if err := convscope.Check(policy); err != nil {
			return fmt.Errorf("config: %s: %w", path, err)
		}
		return nil
	}
	if err := check("policy", c.Policy); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(c.Clients)) {
		if err := check("clients."+name+".policy", c.Clients[name].Policy); err != nil {
			return err
		}
	}
	return nil
}
