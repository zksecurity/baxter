package config

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/secret"
)

// PolicyAgentConfig selects which user messages the policy agent may read.
// Neither source is implicit. Only a client rule deriving auto() consults it.
type PolicyAgentConfig struct {
	Intents           bool          `yaml:"intents,omitempty"`
	T3                *T3Config     `yaml:"t3,omitempty"`
	APIKey            secret.String `yaml:"api-key"`
	DeciderPolicy     `yaml:",inline"`
	Timeout           *Duration `yaml:"timeout,omitempty"`
	MaxCallsPerMinute *int      `yaml:"max-calls-per-minute,omitempty"`
}

// T3Config points at a trusted local service that maps an enrolled principal
// to the complete, current messages of its thread. The agent cannot select it.
type T3Config struct {
	Socket string `yaml:"socket"`
}

func (p PolicyAgentConfig) EffectiveTimeout() time.Duration {
	if p.Timeout != nil {
		return p.Timeout.Std()
	}
	return DefaultDeciderTimeout
}

func (p PolicyAgentConfig) EffectiveMaxCallsPerMinute() int {
	if p.MaxCallsPerMinute != nil {
		return *p.MaxCallsPerMinute
	}
	return DefaultDeciderMaxCallsPerMinute
}

func (c *Config) HasConversation() bool {
	return c != nil && c.PolicyAgent != nil && c.PolicyAgent.T3 != nil
}

func (c *Config) validatePolicyAgent() error {
	p := c.PolicyAgent
	if p == nil {
		return nil
	}
	var problem string
	switch {
	case !p.Intents && p.T3 == nil:
		problem = "enable intents or configure t3, or both"
	case p.T3 != nil && (!filepath.IsAbs(p.T3.Socket) || grantval.ContainsDisallowedRune(p.T3.Socket)):
		problem = "t3.socket must be an absolute path"
	case strings.TrimSpace(p.APIKey.Reveal()) == "":
		problem = "api-key is required"
	case p.Endpoint != "" && !validateDeciderEndpoint(p.Endpoint):
		problem = "endpoint must be an HTTPS URL without user info, query or fragment"
	case p.Model != "" && !validDeciderModel(p.Model):
		problem = "invalid model"
	case p.Effort != "" && !validDeciderEffort(p.Effort):
		problem = "invalid effort"
	case p.EffectiveTimeout() <= 0 || p.EffectiveTimeout() > MaxDeciderTimeout:
		problem = "timeout must be positive and at most " + MaxDeciderTimeout.String()
	case p.EffectiveMaxCallsPerMinute() <= 0 || p.EffectiveMaxCallsPerMinute() > MaxDeciderCallsPerMinute:
		problem = fmt.Sprintf("max-calls-per-minute must be between 1 and %d", MaxDeciderCallsPerMinute)
	default:
		return nil
	}
	err := fmt.Errorf("config: policy-agent: %s", problem)
	return cfgval.Check(err.Error(), err)
}
