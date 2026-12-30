package credservice

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

func messageFixture(t *testing.T, now func() time.Time, judge func([]string) string) (*Manager, Identity) {
	t.Helper()
	return sourceFixture(t, now, true, nil, judge)
}

func sourceFixture(t *testing.T, now func() time.Time, intents bool, chat *config.T3Config, judge func([]string) string) (*Manager, Identity) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input []struct{ Content []struct{ Text string } }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Input) != 2 || len(body.Input[1].Content) < 3 {
			t.Error("bad policy request", err)
			return
		}
		parts := body.Input[1].Content
		var texts []string
		for _, p := range parts[1 : len(parts)-1] {
			texts = append(texts, strings.TrimSpace(p.Text))
		}
		for _, s := range []string{"# Conversation", "The agent wrote since", "@quote agent", "user:alice", "the parent", "the child"} {
			if chat == nil && strings.Contains(parts[0].Text+body.Input[0].Content[0].Text+parts[len(parts)-1].Text, s) {
				t.Errorf("intent-only prompt contains %q", s)
			}
		}
		answer := judge(texts)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": answer}}}}})
	}))
	t.Cleanup(server.Close)
	cfg := intentTestConfig(t, server.URL+"/v1/decisions")
	cfg.Owner = "alice"
	cfg.PolicyAgent = &config.PolicyAgentConfig{Intents: intents, T3: chat, APIKey: cfg.PolicyAgent.APIKey, DeciderPolicy: config.DeciderPolicy{Endpoint: server.URL + "/v1/responses"}}
	cfg.Clients = map[string]config.ClientConfig{enrolled.Client: {TokenHash: config.HashClientToken(enrolled.Token), Policy: `auto() :- request("git.push", "github.com/acme/widgets"). deny() :- request("git.push", "github.com/acme/widgets", "main").`}}
	m, _, id := newIntentTestManager(t, cfg, server.Client(), now)
	return m, id
}

const firstMessage = "Push the fixes to dev and test"
const followUp = "Now only push to staging"
const firstPolicy = `# @goal: Push the fixes
# @quote user: Push the fixes to dev and test
allow() :- request("git.push", "github.com/acme/widgets", "dev").`
const nextPolicy = `# @goal: Push to staging
# @quote user: Now only push to staging
allow() :- request("git.push", "github.com/acme/widgets", "staging").`

func TestApprovedMessageBudget(t *testing.T) {
	now, advance := reviewTestClock()
	m, id := messageFixture(t, now, func(texts []string) string {
		if len(texts) != 17 || texts[0] != firstMessage || texts[16] != followUp {
			t.Error("follow-up dropped earlier instructions")
		}
		return nextPolicy
	})
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	for i := range 15 {
		askPolicy(t, m, id, CreateIntentInput{Text: fmt.Sprintf("Review change %d.", i)})
	}
	advance(25 * time.Hour)
	askPolicy(t, m, id, CreateIntentInput{Text: followUp})
	tryAccess{t, m, id}.want(true, "github:contents:write", "acme/widgets@staging")

	for _, length := range []int{1, MaxIntentBytes} {
		s := &sessionState{intents: make(map[string]*intentState)}
		text := strings.Repeat("x", length)
		for i := range min(maxApprovedMessages, maxApprovedTextBytes/length) {
			if !s.hasRoomForMessage(text, now()) {
				t.Fatalf("refused message %d of size %d", i+1, length)
			}
			s.intents[fmt.Sprint(i)] = &intentState{persistentMessage: true, text: text}
		}
		if s.hasRoomForMessage("x", now()) {
			t.Fatalf("exceeded the budget after %d messages", len(s.intents))
		}
	}
}

func TestApprovedMessagesAmendPolicy(t *testing.T) {
	var calls atomic.Int64
	m, id := messageFixture(t, nil, func(texts []string) string {
		switch n := calls.Add(1); n {
		case 1, 2:
			if !reflect.DeepEqual(texts, []string{firstMessage}) {
				t.Errorf("draft was sent: %q", texts)
			}
			if n == 1 {
				return firstPolicy
			}
			return firstPolicy + "\n" + `allow() :- request("git.push", "github.com/acme/widgets", "test").`
		default:
			if !reflect.DeepEqual(texts, []string{firstMessage, followUp}) {
				t.Errorf("history %q", texts)
			}
			return nextPolicy
		}
	})
	try := tryAccess{t, m, id}
	push := func(ok bool, branch string) {
		t.Helper()
		try.want(ok, "github:contents:write", "acme/widgets@"+branch)
	}
	submit := func(text string) *CreateIntentResult {
		it, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	one := submit(firstMessage)
	push(false, "dev")
	if calls.Load() != 0 {
		t.Fatal("the model saw a pending message")
	}
	approveIntentForTest(t, m, one.RequestID, "alice")
	g, err := authorizeTool(t, m, id, "github:contents:write", "acme/widgets@dev")
	if err != nil {
		t.Fatal(err)
	}
	two := submit(followUp)
	push(true, "test") // the policy did not cover it, so the model may amend it
	push(true, "dev")
	push(false, "main") // explicit deny is final
	if calls.Load() != 2 {
		t.Fatalf("got %d calls, want 2", calls.Load())
	}
	view, err := m.ReviewRequest(t.Context(), two.RequestID, "alice", nil)
	if err != nil || view.Intent == nil || view.Intent.Text != followUp || view.SessionID == "" {
		t.Fatalf("draft and history link %+v, %v", view, err)
	}
	approveIntentForTest(t, m, two.RequestID, "alice")
	if !isClosed(g.Done) {
		t.Fatal("earlier grant survived the new message")
	}
	push(false, "dev")
	push(true, "staging")
	if calls.Load() != 3 {
		t.Fatalf("expected a single new policy, got %d calls", calls.Load())
	}
	list, err := m.ListIntents(t.Context(), id)
	if err != nil || len(list.Intents) != 2 {
		t.Fatalf("history %+v %v", list, err)
	}
	if _, err := m.DeleteIntent(t.Context(), id, two.IntentID); err != nil {
		t.Fatal(err)
	}
	push(false, "dev")
	push(false, "staging")
	if calls.Load() != 3 {
		t.Fatal("agent could remove the qualification and recover the original access")
	}
}

func TestUserMessageReopensRefusal(t *testing.T) {
	m, id := messageFixture(t, nil, func(texts []string) string {
		if len(texts) == 1 {
			return "refuse"
		}
		return nextPolicy
	})
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	try := tryAccess{t, m, id}
	try.want(false, "github:contents:write", "acme/widgets@staging")
	askPolicy(t, m, id, CreateIntentInput{Text: followUp})
	try.want(true, "github:contents:write", "acme/widgets@staging")
}

func TestMessageDuringDecision(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	m, id := messageFixture(t, nil, func(texts []string) string {
		if len(texts) == 1 {
			close(started)
			<-finish
			return firstPolicy
		}
		return nextPolicy
	})
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	pair := concPair(t, "github:contents:write", "acme/widgets@dev")
	result := make(chan error, 1)
	go func() {
		_, err := m.Authorize(WithGitHubOperation(t.Context(), "git.push", nil), id, pair)
		result <- err
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatal("no decision", err)
	case <-time.After(5 * time.Second):
		close(finish)
		t.Fatal("no decision")
	}
	askPolicy(t, m, id, CreateIntentInput{Text: followUp})
	close(finish)
	if err := <-result; err == nil {
		t.Fatal("stale policy granted access")
	}
	tryAccess{t, m, id}.want(false, "github:contents:write", "acme/widgets@dev")
}

func TestMessageReviewSurvivesPolicyPause(t *testing.T) {
	now, advance := reviewTestClock()
	m, id := messageFixture(t, now, func([]string) string { return firstPolicy })
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	grant, err := authorizeTool(t, m, id, "github:contents:write", "acme/widgets@dev")
	if err != nil {
		t.Fatal(err)
	}
	// Open the review shortly before the policy pauses so the review's own
	// 24-hour window is still open when we approve it.
	advance(grant.ExpiresAt.Sub(now()) - time.Hour)
	pending, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: followUp})
	if err != nil {
		t.Fatal(err)
	}
	view, err := m.ReviewRequest(t.Context(), pending.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	advance(time.Hour)
	if _, err := m.StatusSnapshot(t.Context()); err != nil || !isClosed(grant.Done) {
		t.Fatal("expected the grant to have ended during review")
	}
	ctx := WithActorIdentity(viewApproveCtx(t.Context(), view), "https://idp.example.com", "alice")
	if _, err := m.ApproveRequest(ctx, pending.RequestID, "alice", nil); err != nil {
		t.Fatalf("a message disappeared between review and approval: %v", err)
	}
}

// An uncovered push may prompt an amendment. An explicit denial on main
// in the agent-written policy must not prompt the model to override itself.
func TestPolicyAgentReconsidersUncoveredPush(t *testing.T) {
	var answer atomic.Value
	m, _, id, calls := clientPolicyFixture(t, `auto() :- request("git.push","github.com/acme/widgets").`, &answer)
	try := tryAccess{t, m, id}
	try.want(false, "github:contents:write", "acme/widgets@dev")
	if calls.Load() != 0 {
		t.Fatal("consulted model before any user message")
	}
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	const explicit = `
deny() :- request("git.push", "github.com/acme/widgets", "main").`
	answer.Store(firstPolicy + explicit)
	try.want(true, "github:contents:write", "acme/widgets@dev")
	try.want(false, "github:contents:write", "acme/widgets@main")
	if calls.Load() != 1 {
		t.Fatalf("explicit denial triggered reconsideration after %d calls", calls.Load())
	}
	answer.Store(firstPolicy + "\n" + `allow() :- request("git.push", "github.com/acme/widgets", "test").` + explicit)
	try.want(true, "github:contents:write", "acme/widgets@test")
	try.want(false, "github:contents:write", "acme/widgets@main")
	if calls.Load() != 2 {
		t.Fatalf("expected one amendment, got %d calls", calls.Load())
	}
}
