package config

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/secret"
)

// AutoMode says what the Datalog policies and the permission agent do.
type AutoMode string

const (
	AutoOff    AutoMode = "off"
	AutoShadow AutoMode = "shadow" // write down what they would decide
	AutoOn     AutoMode = "on"     // decide; not built yet
)

// PermissionsConfig has the ways in which an agent gets access.
type PermissionsConfig struct {
	Auto AutoConfig `yaml:"auto,omitempty"`
}

// AutoConfig is for decisions without a person: by the Datalog policies of the clients, and by
// a permission agent that reads the conversation.
type AutoConfig struct {
	Mode AutoMode `yaml:"mode,omitempty"`
	// Log is the folder for what shadow mode writes down.
	Log string `yaml:"log,omitempty"`
	// Model and Conversations are for the permission agent. Without them, only the policies
	// of the clients are used.
	Model         *AutoModelConfig    `yaml:"model,omitempty"`
	Conversations ConversationsConfig `yaml:"conversations,omitempty"`
}

// AutoModelConfig is the model of the permission agent.
type AutoModelConfig struct {
	Name     string        `yaml:"name"`
	APIKey   secret.String `yaml:"api-key"`
	Endpoint string        `yaml:"endpoint,omitempty"`
	Effort   string        `yaml:"effort,omitempty"`
	// MaxCallsPerHour is for all agents together.
	MaxCallsPerHour int `yaml:"max-calls-per-hour,omitempty"`
}

// ConversationsConfig has the chat programs that Baxter can read.
type ConversationsConfig struct {
	T3Code *T3CodeConfig `yaml:"t3code,omitempty"`
}

// T3CodeConfig is a T3 Code server.
type T3CodeConfig struct {
	URL   string        `yaml:"url"` // of its MCP endpoint
	Token secret.String `yaml:"token"`
}

// Defaults of AutoModelConfig.
const (
	DefaultAutoModelEndpoint = "https://api.openai.com/v1/responses"
	DefaultAutoModelEffort   = "medium"
	DefaultAutoModelCalls    = 60
	maxAutoModelCalls        = 10_000
)

// WithDefaults returns p with everything that was left out.
func (p AutoModelConfig) WithDefaults() AutoModelConfig {
	if p.Endpoint == "" {
		p.Endpoint = DefaultAutoModelEndpoint
	}
	if p.Effort == "" {
		p.Effort = DefaultAutoModelEffort
	}
	if p.MaxCallsPerHour == 0 {
		p.MaxCallsPerHour = DefaultAutoModelCalls
	}
	return p
}

func (c *Config) validateAuto() error {
	refuse := func(text string) error { return cfgval.Check("config: "+text, errors.New("config: "+text)) }
	agent, chats := c.Permissions.Auto.Model != nil, c.Permissions.Auto.Conversations.T3Code != nil
	switch c.Permissions.Auto.Mode {
	case "", AutoOff:
		return nil // the rest can stay in place for later
	case AutoOn:
		return refuse("permissions.auto.mode: on is not available yet, only off and shadow")
	case AutoShadow:
	default:
		return refuse("permissions.auto.mode must be off or shadow")
	}
	if !filepath.IsAbs(c.Permissions.Auto.Log) || filepath.Clean(c.Permissions.Auto.Log) != c.Permissions.Auto.Log || c.Permissions.Auto.Log == "/" {
		return refuse("permissions.auto.mode: shadow needs permissions.auto.log, the full path of a folder for its log")
	}
	if agent != chats {
		return refuse("permissions.auto.model and permissions.auto.conversations belong together: set both or none")
	}
	if !agent {
		return nil
	}
	p := c.Permissions.Auto.Model.WithDefaults()
	switch {
	case p.Name == "" || strings.TrimSpace(p.Name) != p.Name || len(p.Name) > maxDeciderModelLength:
		return refuse("permissions.auto.model.name is required")
	case strings.TrimSpace(p.APIKey.Reveal()) == "":
		return refuse("permissions.auto.model.api-key is required")
	case !validateDeciderEndpoint(p.Endpoint):
		return refuse("permissions.auto.model.endpoint must be an https:// URL without userinfo, query, or fragment")
	case p.MaxCallsPerHour < 1 || p.MaxCallsPerHour > maxAutoModelCalls:
		return refuse("permissions.auto.model.max-calls-per-hour must be between 1 and 10000")
	case !validateDeciderEndpoint(c.Permissions.Auto.Conversations.T3Code.URL):
		return refuse("permissions.auto.conversations.t3code.url must be an https:// URL without userinfo, query, or fragment")
	case strings.TrimSpace(c.Permissions.Auto.Conversations.T3Code.Token.Reveal()) == "":
		return refuse("permissions.auto.conversations.t3code.token is required")
	}
	return nil
}
