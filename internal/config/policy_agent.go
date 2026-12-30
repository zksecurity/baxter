package config

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/convscope/t3chat"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/secret"
)

// PolicyAgentConfig selects which user messages the policy agent may read.
// No source is implicit. Only a client rule deriving auto() consults it.
type PolicyAgentConfig struct {
	Intents           bool          `yaml:"intents,omitempty"`
	T3                *T3Config     `yaml:"t3,omitempty"`
	CLI               *CLIConfig    `yaml:"cli,omitempty"`
	APIKey            secret.String `yaml:"api-key"`
	Guidance          string        `yaml:"guidance,omitempty"` // operator conventions, separate from user messages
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

// CLIConfig selects the bridge of bx-session, which carries what operators type to
// Claude Code, Codex or ACP agents in a terminal. Only the named client can use it.
type CLIConfig struct {
	Client string `yaml:"client"`
	Socket string `yaml:"socket"`
}

// Source binds enrollments to this bridge, as T3Config.Source does for T3.
func (c CLIConfig) Source() string {
	return fmt.Sprintf("cli:%x", sha256.Sum256([]byte(c.Socket)))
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
	if cli := c.CLIConversation(client); cli != nil {
		return cli.Source()
	}
	if !c.HasConversation(client) {
		return ""
	}
	return c.PolicyAgent.T3.Source()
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

// CLIConversation returns the bridge that a client is bound to, or nil. It takes
// precedence over a T3 socket, which otherwise serves every client.
func (c *Config) CLIConversation(client string) *CLIConfig {
	if c == nil || c.PolicyAgent == nil || c.PolicyAgent.CLI == nil || c.PolicyAgent.CLI.Client != client {
		return nil
	}
	return c.PolicyAgent.CLI
}

func (c *Config) HasConversation(client string) bool {
	if c.CLIConversation(client) != nil {
		return true
	}
	if c == nil || c.PolicyAgent == nil || c.PolicyAgent.T3 == nil {
		return false
	}
	t := c.PolicyAgent.T3
	return t.Socket != "" || t.Client == client && t.Endpoint != ""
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

func (c *Config) validatePolicyAgent() error {
	p := c.PolicyAgent
	if p == nil {
		return nil
	}
	var problem string
	t, cli := p.T3, p.CLI
	switch {
	case !p.Intents && t == nil && cli == nil:
		problem = "enable intents, or configure t3 or cli"
	case cli != nil && (cli.Client == "" || c.Clients[cli.Client].TokenHash == ""):
		problem = "cli.client must name a configured client"
	case cli != nil && (!filepath.IsAbs(cli.Socket) || grantval.ContainsDisallowedRune(cli.Socket)):
		problem = "cli.socket must be an absolute path"
	case cli != nil && t != nil && (t.Client == cli.Client || t.Socket == cli.Socket):
		problem = "cli and t3 need different clients and sockets"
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
	case !validGuidance(p.Guidance):
		problem = fmt.Sprintf("guidance must be plain text of at most %d bytes", maxDeciderPromptBytes)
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
