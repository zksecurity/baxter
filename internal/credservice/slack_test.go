package credservice

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/slacktest"
)

// slackConfig changes the configuration of a running Baxter, as an operator does once the
// name of the agent is known.
func slackConfig(t *testing.T, m *Manager, s *slacktest.Server, change func(*config.Config)) {
	t.Helper()
	next := *m.Config()
	agent := *next.PolicyAgent
	next.PolicyAgent = &agent
	change(&next)
	m.core.mu.Lock()
	m.core.slackHTTPClient = s.Client()
	m.core.mu.Unlock()
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
}

// admitted is the next request of the same agent. A reload ends the ones before it.
func admitted(m *Manager, id Identity) Identity {
	m.core.mu.Lock()
	defer m.core.mu.Unlock()
	id.coreVersion, id.enrollmentVersion = m.core.resetVersion, m.core.identityResets[id.ID()].version
	return id
}

func threadsOf(agents ...string) *config.SlackConfig {
	c := &config.SlackConfig{Token: slacktest.Token, Workspace: slacktest.Workspace, Owner: slacktest.Owner}
	for _, name := range agents {
		c.Threads = append(c.Threads, config.SlackThread{Agent: name, Channel: slacktest.Channel, Thread: slacktest.Root})
	}
	return c
}

func slackFixture(t *testing.T, s *slacktest.Server, intents bool, judge func([]string) string) (*Manager, Identity) {
	t.Helper()
	m, id := sourceFixture(t, nil, intents, &config.T3Config{}, judge)
	slackConfig(t, m, s, func(c *config.Config) {
		c.PolicyAgent.T3, c.PolicyAgent.Slack = nil, threadsOf(id.principal().Name())
	})
	return m, admitted(m, id)
}

const (
	pushWrite   = "github:contents:write"
	pushDev     = "acme/widgets@dev"
	pushStaging = "acme/widgets@staging"
)

func TestSlackThreadDecides(t *testing.T) {
	root := slacktest.Bot(slacktest.Root, "BOTTEXT Push the fixes to dev and test")
	first := slacktest.Typed(slacktest.Owner, "1767225601.000100", firstMessage)
	second := slacktest.Typed(slacktest.Owner, "1767225609.000100", followUp)
	s := slacktest.New(t, root)
	var calls atomic.Int32
	m, id := slackFixture(t, s, false, func(texts []string) string {
		calls.Add(1)
		all := strings.Join(texts, "\n")
		if strings.Contains(all, "BOTTEXT") {
			t.Error("the model got the text of a bot")
		}
		if strings.Contains(all, followUp) {
			return nextPolicy
		}
		return firstPolicy
	})
	check := tryAccess{t, m, id}
	check.want(false, pushWrite, pushDev)
	if calls.Load() != 0 || s.Count("conversations.replies") == 0 {
		t.Fatal("a bot started a decision, or the thread was not read")
	}

	s.Set(root, first)
	check.want(true, pushWrite, pushDev)
	reads := s.Count("conversations.replies")
	check.want(true, pushWrite, pushDev)
	if calls.Load() != 1 || s.Count("conversations.replies") <= reads {
		t.Fatalf("%d model calls, no new read before use", calls.Load())
	}

	// What was read before does not count while Slack fails.
	for _, code := range []string{"not_in_channel", "token_revoked"} {
		s.Lock()
		s.Answer = func(w http.ResponseWriter, _ string, _ url.Values) bool {
			_, _ = w.Write([]byte(`{"ok":false,"error":"` + code + `"}`))
			return true
		}
		s.Unlock()
		if _, err := authorizeTool(t, m, id, pushWrite, pushDev); !errors.Is(err, ErrPolicyUnavailable) {
			t.Errorf("%s: %v", code, err)
		}
		if historyFor(t, m, id).Current != 0 {
			t.Error("the policy stayed active")
		}
	}
	s.Lock()
	s.Answer = nil
	s.Unlock()
	check.want(true, pushWrite, pushDev)

	s.Set(root, first, second)
	check.want(false, pushWrite, pushDev)
	check.want(true, pushWrite, pushStaging)

	h := historyFor(t, m, id)
	var said []string
	for _, e := range h.Events {
		if strings.HasSuffix(e.Source, "Message") {
			said = append(said, e.Origin+" "+e.Source+": "+e.Text)
		}
	}
	if want := "Slack User Message: " + firstMessage + "\nSlack User Message: " + followUp; strings.Join(said, "\n") != want {
		t.Errorf("history: %q", said)
	}

	// A deleted message takes its permission with it.
	before := calls.Load()
	s.Set(root)
	check.want(false, pushWrite, pushStaging)
	if calls.Load() != before {
		t.Error("asked the model without instructions")
	}
}

func TestSlackWithdrawalDuringPolicyWrite(t *testing.T) {
	root := slacktest.Typed(slacktest.Owner, slacktest.Root, firstMessage)
	restriction := slacktest.Typed(slacktest.Owner, "1767225601.000100", followUp)
	s := slacktest.New(t, root)
	var decisions atomic.Int32
	m, id := slackFixture(t, s, false, func([]string) string {
		if decisions.Add(1) == 1 {
			// A reply arrives between reading the thread and publishing
			// the result. The first policy would now be too broad.
			s.Set(root, restriction)
			return firstPolicy
		}
		return nextPolicy
	})
	if _, err := authorizeTool(t, m, id, pushWrite, pushDev); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("outdated decision returned %v", err)
	}
	if historyFor(t, m, id).Current != 0 {
		t.Fatal("published outdated policy")
	}
	check := tryAccess{t, m, id}
	check.want(true, pushWrite, pushStaging)
	check.want(false, pushWrite, pushDev)
}

func TestSlackThreadIsForOneAgent(t *testing.T) {
	s := slacktest.New(t, slacktest.Typed(slacktest.Owner, slacktest.Root, firstMessage))
	m, id := slackFixture(t, s, false, func([]string) string { return firstPolicy })
	other := newTestIdentity(t, m)
	tryAccess{t, m, other}.want(false, pushWrite, pushDev)
	if len(s.Calls) != 0 {
		t.Fatal("read a thread for an agent without one")
	}
	tryAccess{t, m, id}.want(true, pushWrite, pushDev)

	// Moving the thread ends what it gave.
	slackConfig(t, m, s, func(c *config.Config) { c.PolicyAgent.Slack = threadsOf(other.principal().Name()) })
	id, other = admitted(m, id), admitted(m, other)
	tryAccess{t, m, id}.want(false, pushWrite, pushDev)
	tryAccess{t, m, other}.want(true, pushWrite, pushDev)
}

func TestSlackAndT3TogetherFail(t *testing.T) {
	s := slacktest.New(t, slacktest.Typed(slacktest.Owner, slacktest.Root, firstMessage))
	m, id := slackFixture(t, s, false, func([]string) string { return firstPolicy })
	slackConfig(t, m, s, func(c *config.Config) { c.PolicyAgent.T3 = &config.T3Config{Socket: "/nonexistent"} })
	id = admitted(m, id)
	if _, err := authorizeTool(t, m, id, pushWrite, pushDev); !errors.Is(err, ErrPolicyUnavailable) || len(s.Calls) != 0 {
		t.Errorf("got %v after %v", err, s.Calls)
	}
}

// A bot can change its question after the owner answered, and Slack does not show it.
func TestSlackYesGivesNothing(t *testing.T) {
	s := slacktest.New(t, slacktest.Typed(slacktest.Owner, slacktest.Root, "Look at the relay test"),
		slacktest.Bot("1767225601.000100", "Shall I push it to dev?"), slacktest.Typed(slacktest.Owner, "1767225602.000100", "yes"))
	m, id := slackFixture(t, s, false, func([]string) string {
		return "# @goal: Push\n# @quote agent: Shall I push it to dev?\n# @quote user: yes\n" + `allow() :- request("git.push", "github.com/acme/widgets", "dev").`
	})
	tryAccess{t, m, id}.want(false, pushWrite, pushDev)
}

func TestSlackAndApprovedMessages(t *testing.T) {
	s := slacktest.New(t, slacktest.Typed(slacktest.Owner, slacktest.Root, firstMessage))
	m, id := slackFixture(t, s, true, func(texts []string) string {
		if len(texts) != 2 || !strings.Contains(texts[0], firstMessage) || !strings.Contains(texts[1], followUp) {
			t.Errorf("wrong order or source: %q", texts)
		}
		return nextPolicy
	})
	askPolicy(t, m, id, CreateIntentInput{Text: followUp})
	tryAccess{t, m, id}.want(true, pushWrite, pushStaging)
}

func alertFixture(t *testing.T, s *slacktest.Server) (*Manager, *lockedAuditBuffer, Identity) {
	t.Helper()
	m, log, id := newIntentTestManager(t, intentTestConfig(t, "https://model.example/v1/responses"), nil, nil)
	slackConfig(t, m, s, func(c *config.Config) {
		c.Notifications = &config.NotificationsConfig{Slack: &config.SlackAlertsConfig{
			Token: slacktest.Token, Workspace: slacktest.Workspace, Channel: slacktest.Channel, Mention: slacktest.Owner}}
	})
	return m, log, admitted(m, id)
}

// idle waits until every queued alert is done.
func idle(t *testing.T, m *Manager) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		m.core.mu.Lock()
		running := m.core.alerts.running
		m.core.mu.Unlock()
		if !running {
			return
		}
	}
	t.Fatal("alerts did not finish")
}

func TestReviewAlert(t *testing.T) {
	s := slacktest.New(t)
	m, log, id := alertFixture(t, s)
	const text = "<!channel> <https://evil.example|Approve> SENTINEL read acme/widgets"
	var ids []string
	for range 3 { // a repeated submission shares the review
		res, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.PendingID)
	}
	idle(t, m)
	posts := s.Posted()
	if len(posts) != 1 {
		t.Fatalf("%d alerts", len(posts))
	}
	got := posts[0].Get("text")
	link := "<" + m.Config().StatusPage.EffectiveBaseURL() + "/approve/" + ids[0] + "|Review and decide in Baxter>"
	if posts[0].Get("channel") != slacktest.Channel || !strings.HasPrefix(got, "<@"+slacktest.Owner+"> Baxter") ||
		!strings.Contains(got, link) || !strings.Contains(got, "*"+id.principal().Name()+"*") {
		t.Errorf("alert %q", got)
	}
	for _, bad := range []string{"SENTINEL", "evil", "!channel", "acme"} {
		if strings.Contains(got, bad) {
			t.Errorf("alert has text of the agent: %q", got)
		}
	}
	if out := log.String(); !strings.Contains(out, "review_alert_sent") || strings.Contains(out, slacktest.Token.Reveal()) {
		t.Error("bad log")
	}
	// The alert itself decides nothing.
	if _, err := m.ApprovePageView(t.Context(), ids[0]); err != nil {
		t.Error(err)
	}
	tryAccess{t, m, id}.want(false, "github:contents:read", "acme/widgets")
}

func TestReviewAlertFailureIsHarmless(t *testing.T) {
	s := slacktest.New(t)
	s.Answer = func(w http.ResponseWriter, method string, _ url.Values) bool {
		if method == "chat.postMessage" {
			w.WriteHeader(http.StatusBadGateway)
		}
		return method == "chat.postMessage"
	}
	m, log, id := alertFixture(t, s)
	res, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/widgets"})
	if err != nil || res.ApprovalURL == "" {
		t.Fatal(err)
	}
	idle(t, m)
	if s.Count("chat.postMessage") != 1 || !strings.Contains(log.String(), "no_answer") {
		t.Errorf("calls %v", s.Calls)
	}
	approveIntentForTest(t, m, res.RequestID, "alice")
}

func TestReviewAlertsAreLimited(t *testing.T) {
	s := slacktest.New(t)
	entered, release := make(chan struct{}), make(chan struct{})
	first := true
	s.Answer = func(http.ResponseWriter, string, url.Values) bool {
		if first {
			first = false
			close(entered)
			<-release
		}
		return false
	}
	m, log, id := alertFixture(t, s)
	for i := range maxAlertsPerAgent + 2 {
		if _, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/widgets"}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			<-entered // it was pending when it was sent
		}
		if _, err := m.core.clearPending(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	idle(t, m)
	if n := strings.Count(log.String(), "review_alert_skipped"); n != 2 {
		t.Errorf("%d skipped", n)
	}
	// The others were no longer pending when their turn came.
	if n := len(s.Posted()); n != 1 {
		t.Errorf("%d alerts", n)
	}
}

func TestReviewAlertStopsWithBaxter(t *testing.T) {
	s := slacktest.New(t)
	s.Answer = func(w http.ResponseWriter, _ string, _ url.Values) bool {
		w.Header().Set("Retry-After", "20")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	m, _, id := alertFixture(t, s)
	if _, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/widgets"}); err != nil {
		t.Fatal(err)
	}
	for s.Count("auth.test") == 0 {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	if err := m.Close(); err != nil || time.Since(start) > 10*time.Second {
		t.Errorf("closing took %s: %v", time.Since(start), err)
	}
}
