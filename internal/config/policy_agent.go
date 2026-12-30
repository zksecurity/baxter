package config

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/convscope/t3chat"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/secret"
)

// PolicyAgentConfig selects which user messages the policy agent may read.
// Neither source is implicit. Only a client rule deriving auto() consults it.
type PolicyAgentConfig struct {
	Intents           bool          `yaml:"intents,omitempty"`
	T3                *T3Config     `yaml:"t3,omitempty"`
	Slack             *SlackConfig  `yaml:"slack,omitempty"`
	APIKey            secret.String `yaml:"api-key"`
	DeciderPolicy     `yaml:",inline"`
	Timeout           *Duration `yaml:"timeout,omitempty"`
	MaxCallsPerMinute *int      `yaml:"max-calls-per-minute,omitempty"`
}

// T3Config selects either a principal-aware Unix bridge or T3's MCP
// endpoint. Only the named bootstrap client may reserve IDs at that endpoint.
type T3Config struct {
	Socket   string        `yaml:"socket,omitempty"`
	Client   string        `yaml:"client,omitempty"`
	Endpoint string        `yaml:"endpoint,omitempty"`
	Token    secret.String `yaml:"token,omitempty"`
	SPKIPins []string      `yaml:"spki-pins,omitempty"`
}

// Source binds enrollments to the operator-selected endpoint across reloads.
// Rotating the read credential or TLS keys does not change the source.
func (t T3Config) Source() string {
	if t.Endpoint == "" {
		return ""
	}
	return fmt.Sprintf("t3:%x", sha256.Sum256([]byte(t.Endpoint)))
}

func (c *Config) ExternalSource(client string) string {
	if !c.HasConversation(client) {
		return ""
	}
	return c.PolicyAgent.T3.Source()
}

// SlackThread returns the thread that the operator chose for an agent.
func (c *Config) SlackThread(agent string) (SlackThread, bool) {
	if c == nil || c.PolicyAgent == nil || c.PolicyAgent.Slack == nil || agent == "" {
		return SlackThread{}, false
	}
	for _, t := range c.PolicyAgent.Slack.Threads {
		if t.Agent == agent {
			return t, true
		}
	}
	return SlackThread{}, false
}

// AgentHasConversation is HasConversation for one agent, as a Slack thread
// belongs to an agent and not to all agents of a client.
func (c *Config) AgentHasConversation(client, agent string) bool {
	_, slack := c.SlackThread(agent)
	return slack || c.HasConversation(client)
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

// HasConversation reports whether T3 has a conversation for each agent of the client.
func (c *Config) HasConversation(client string) bool {
	if c == nil || c.PolicyAgent == nil || c.PolicyAgent.T3 == nil {
		return false
	}
	t := c.PolicyAgent.T3
	return t.Socket != "" || t.Client == client && t.Endpoint != ""
}

func (c *Config) validatePolicyAgent() error {
	p := c.PolicyAgent
	if p == nil {
		return nil
	}
	var problem string
	t := p.T3
	switch {
	case !p.Intents && p.T3 == nil && p.Slack == nil:
		problem = "enable intents or configure t3 or slack"
	case p.Slack != nil && t != nil && t.Socket != "":
		problem = "t3.socket covers every agent, so slack cannot be used with it"
	case p.Slack != nil && p.Slack.problem() != "":
		problem = p.Slack.problem()
	case t != nil && !t3chat.ValidSPKIPins(t.Endpoint, t.SPKIPins):
		problem = "t3.spki-pins requires HTTPS and one or two distinct sha256:<64 lowercase hex> digests"
	case t != nil && t.Socket != "" && (t.Client != "" || t.Endpoint != "" || t.Token.Reveal() != ""):
		problem = "configure either t3.socket or a direct T3 endpoint"
	case t != nil && t.Socket != "" && (!filepath.IsAbs(t.Socket) || grantval.ContainsDisallowedRune(t.Socket)):
		problem = "t3.socket must be an absolute path"
	case t != nil && t.Socket == "" && (!t3chat.ValidEndpoint(t.Endpoint) || grantval.ContainsDisallowedRune(t.Endpoint)):
		problem = "t3.endpoint must be an HTTPS URL ending in /mcp, or HTTP on loopback"
	case t != nil && t.Socket == "" && (t.Client == "" || c.Clients[t.Client].TokenHash == ""):
		problem = "t3.client must name a configured client"
	case t != nil && t.Socket == "" && (strings.TrimSpace(t.Token.Reveal()) == "" || strings.ContainsAny(t.Token.Reveal(), " \t\r\n") || grantval.ContainsDisallowedRune(t.Token.Reveal())):
		problem = "t3.token must be a nonempty bearer credential"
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
