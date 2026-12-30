package credservice

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/slack"
)

const (
	// An agent can clear a request and ask again. This limits how often that
	// can disturb the owner.
	maxAlertsPerAgent = 5
	alertWindow       = 10 * time.Minute
	maxQueuedAlerts   = 64
	alertInterval     = time.Second // Slack allows about one per second in a channel
	alertTimeout      = time.Minute // also covers a short rate limit
)

// alertQueue has the pending requests that the owner has not heard of yet. An
// alert only carries a link: the owner signs in and decides on that page.
type alertQueue struct {
	client  *slack.Client
	queue   []queuedAlert
	running bool
	recent  map[string][]time.Time // by principal
}

type queuedAlert struct {
	request string
	last    bool // of this agent for now
}

// connectSlackLocked makes the clients for a configuration. A new one checks
// its token and workspace again.
func (c *memoryCore) connectSlackLocked(cfg *config.Config) {
	c.slackThreads, c.alerts.client = nil, nil
	if cfg.PolicyAgent != nil && cfg.PolicyAgent.Slack != nil {
		s := cfg.PolicyAgent.Slack
		c.slackThreads = slack.New(s.Token, s.Workspace, c.slackHTTPClient)
	}
	if cfg.Notifications != nil && cfg.Notifications.Slack != nil {
		s := cfg.Notifications.Slack
		c.alerts.client = slack.New(s.Token, s.Workspace, c.slackHTTPClient)
	}
}

// queueAlertLocked runs once for each new pending request. A repeated
// submission shares the request, so it causes no second alert. It never
// blocks or fails the request.
func (c *memoryCore) queueAlertLocked(pr *pendingRequest, now time.Time) {
	a := &c.alerts
	if a.client == nil || c.closed {
		return
	}
	for id, times := range a.recent {
		times = slices.DeleteFunc(times, func(at time.Time) bool { return !at.After(now.Add(-alertWindow)) })
		if len(times) == 0 {
			delete(a.recent, id)
		} else {
			a.recent[id] = times
		}
	}
	sent := len(a.recent[pr.principalID])
	if sent >= maxAlertsPerAgent || len(a.queue) >= maxQueuedAlerts {
		c.queueWarnLocked("review_alert_skipped", "agent_id", pr.identity.Name, "request", pr.id, "reason", "too_many")
		return
	}
	if a.recent == nil {
		a.recent = map[string][]time.Time{}
	}
	a.recent[pr.principalID] = append(a.recent[pr.principalID], now)
	a.queue = append(a.queue, queuedAlert{pr.id, sent+1 == maxAlertsPerAgent})
	if !a.running {
		a.running = true
		c.wg.Go(c.sendAlerts)
	}
}

// sendAlerts runs while there are alerts to send. An alert is sent at most
// once: a lost one is better than two, as bx also prints the link.
func (c *memoryCore) sendAlerts() {
	for {
		c.mu.Lock()
		a := &c.alerts
		if c.closed || len(a.queue) == 0 {
			a.queue, a.running = nil, false
			c.mu.Unlock()
			return
		}
		next := a.queue[0]
		a.queue = a.queue[1:]
		pr, now := c.pendingByID[next.request], c.now().UTC()
		if a.client == nil || pr == nil || pr.state != RequestPending || !now.Before(pr.expiresAt) {
			c.mu.Unlock()
			continue
		}
		// Use the current configuration: the operator may have changed the channel.
		client, channel := a.client, c.cfg.Notifications.Slack.Channel
		text := c.alertTextLocked(pr, next.last)
		c.usage.record(config.SlackAlertsCredentialName, now)
		c.mu.Unlock()

		ctx, cancel := context.WithTimeout(c.baseCtx, alertTimeout)
		err := client.Post(ctx, channel, text)
		cancel()

		c.mu.Lock()
		if err != nil {
			c.queueWarnLocked("review_alert_failed", "agent_id", pr.identity.Name, "request", pr.id, "reason", slack.Code(err))
		} else {
			c.queueInfoLocked("review_alert_sent", "agent_id", pr.identity.Name, "request", pr.id)
		}
		c.unlockAsync()

		timer := time.NewTimer(alertInterval)
		select {
		case <-timer.C:
		case <-c.baseCtx.Done():
			timer.Stop()
		}
	}
}

// alertTextLocked has nothing that the agent wrote. Baxter chose the name of
// the agent, and the rest is of the operator.
func (c *memoryCore) alertTextLocked(pr *pendingRequest, last bool) string {
	what := "a message"
	switch {
	case pr.intent.policy != "" && pr.intent.text != "":
		what = "a message and a policy"
	case pr.intent.policy != "":
		what = "a policy"
	}
	text := ""
	if who := c.cfg.Notifications.Slack.Mention; who != "" {
		text = "<@" + who + "> "
	}
	expires := pr.expiresAt.UTC()
	text += fmt.Sprintf("Baxter (%s): agent *%s* asks you to review %s.\n<%s|Review and decide in Baxter> before <!date^%d^{date_short_pretty} {time}|%s>.",
		slack.Escape(c.cfg.Instance), slack.Escape(pr.identity.Name), what,
		slack.Escape(c.approvalURLLocked(pr.id)), expires.Unix(), expires.Format("2006-01-02 15:04 MST"))
	if last {
		text += "\nAlert limit reached. Check Baxter for further requests from this agent."
	}
	return text
}
