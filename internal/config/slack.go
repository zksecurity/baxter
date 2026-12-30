package config

import (
	"errors"
	"fmt"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/slack"
)

// Names of the Slack tokens among the credentials.
const (
	SlackThreadsCredentialName = "slack_threads"
	SlackAlertsCredentialName  = "slack_alerts"
)

// SlackConfig lets the policy agent read Slack threads. Baxter never learns
// from an agent which thread is its own.
type SlackConfig struct {
	Token     secret.String `yaml:"token"`
	Workspace string        `yaml:"workspace"`
	// Owner is the member ID of the owner. Only messages that this person
	// typed can give permission.
	Owner   string        `yaml:"owner"`
	Threads []SlackThread `yaml:"threads,omitempty"`
}

// SlackThread binds one thread to one agent, by the name that Baxter gave it
// at enrollment. Baxter never gives a name to a second agent.
type SlackThread struct {
	Agent   string `yaml:"agent"`
	Channel string `yaml:"channel"`
	Thread  string `yaml:"thread"` // the timestamp of its first message
}

func (s SlackConfig) problem() string {
	switch {
	case !slack.ValidBotToken(s.Token):
		return "slack.token must be a bot token (xoxb-...)"
	case !slack.ValidWorkspace(s.Workspace):
		return "slack.workspace must be a workspace ID such as T0123ABCD"
	case !slack.ValidMember(s.Owner):
		return "slack.owner must be a member ID such as U0123ABCD"
	}
	for i, t := range s.Threads {
		_, _, err := agentpki.ValidateName(t.Agent)
		switch {
		case err != nil:
			return fmt.Sprintf("slack.threads[%d].agent must be the name that Baxter gave the agent", i)
		case !slack.ValidChannel(t.Channel):
			return fmt.Sprintf("slack.threads[%d].channel must be a channel ID such as C0123ABCD", i)
		case !slack.ValidTimestamp(t.Thread):
			return fmt.Sprintf("slack.threads[%d].thread must be the timestamp of the first message, such as \"1767225600.000100\"", i)
		}
		// An instruction in a shared thread would not say which agent it is for.
		for _, other := range s.Threads[:i] {
			if other.Agent == t.Agent {
				return fmt.Sprintf("slack.threads[%d]: this agent already has a thread", i)
			}
			if other.Channel == t.Channel && other.Thread == t.Thread {
				return fmt.Sprintf("slack.threads[%d]: this thread already belongs to an agent", i)
			}
		}
	}
	return ""
}

// NotificationsConfig says where the owner hears about pending reviews.
type NotificationsConfig struct {
	Slack *SlackAlertsConfig `yaml:"slack,omitempty"`
}

// SlackAlertsConfig is where a link to each pending review goes. It has its
// own token, which only needs to post.
type SlackAlertsConfig struct {
	Token     secret.String `yaml:"token"`
	Workspace string        `yaml:"workspace"`
	// Channel is a channel ID, or the member ID of the owner for a direct message.
	Channel string `yaml:"channel"`
	// Mention is the member ID of the owner, to notify in a channel.
	Mention string `yaml:"mention,omitempty"`
}

func (c *Config) validateNotifications() error {
	n := c.Notifications
	if n == nil {
		return nil
	}
	s := n.Slack
	var problem string
	switch {
	case s == nil:
		problem = "slack is required"
	case !slack.ValidBotToken(s.Token):
		problem = "slack.token must be a bot token (xoxb-...)"
	case !slack.ValidWorkspace(s.Workspace):
		problem = "slack.workspace must be a workspace ID such as T0123ABCD"
	case !slack.ValidChannel(s.Channel) && !slack.ValidMember(s.Channel):
		problem = "slack.channel must be a channel ID such as C0123ABCD or a member ID"
	case s.Mention != "" && !slack.ValidMember(s.Mention):
		problem = "slack.mention must be a member ID such as U0123ABCD"
	default:
		return nil
	}
	err := errors.New("config: notifications: " + problem)
	return cfgval.Check(err.Error(), err)
}

func (c *Config) slackCredentials() []cfgval.CredentialSummary {
	var names []string
	if c.PolicyAgent != nil && c.PolicyAgent.Slack != nil {
		names = append(names, SlackThreadsCredentialName)
	}
	if c.Notifications != nil && c.Notifications.Slack != nil {
		names = append(names, SlackAlertsCredentialName)
	}
	var out []cfgval.CredentialSummary
	for _, name := range names {
		out = append(out, cfgval.CredentialSummary{Name: name, Type: "slack-bot-token", LoadedAt: c.LoadedAt})
	}
	return out
}
