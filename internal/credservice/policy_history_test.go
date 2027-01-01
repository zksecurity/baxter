package credservice

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/grants"
)

func TestPolicyUpdateOutlivesDisconnectedRequest(t *testing.T) {
	for _, amend := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete", true: "supersede"}[amend], func(t *testing.T) {
			var calls atomic.Int32
			started, finish := make(chan struct{}), make(chan struct{})
			m, id := messageFixture(t, nil, func([]string) string {
				if calls.Add(1) == 1 {
					close(started)
					<-finish
					return firstPolicy
				}
				return nextPolicy
			})
			released := false
			defer func() {
				if !released {
					close(finish)
				}
			}()
			askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
			pair, err := grants.ParsePair("github:contents:write", "acme/widgets@dev", nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(WithGitHubOperation(t.Context(), "git.push", nil))
			defer cancel()
			reply := make(chan error, 1)
			go func() { _, err := m.Authorize(ctx, id, pair); reply <- err }()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("model never started")
			case err := <-reply:
				t.Fatalf("returned before writing: %v", err)
			}
			cancel()
			select {
			case err := <-reply:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("caller: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("canceled caller waited for model")
			}
			c := m.core
			c.mu.Lock()
			s := c.active[id.ID()]
			done := s.deciding
			c.mu.Unlock()
			if done == nil {
				t.Fatal("disconnect canceled the in-progress policy")
			}
			if amend {
				askPolicy(t, m, id, CreateIntentInput{Text: followUp})
			}
			close(finish)
			released = true
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("policy update never settled")
			}
			c.mu.Lock()
			granted := len(s.grants)
			c.mu.Unlock()
			if granted != 0 {
				t.Fatal("disconnected operation acquired a grant")
			}
			h := historyFor(t, m, id)
			if amend {
				if h.Current != 0 {
					t.Fatal("superseded policy was activated")
				}
			} else if h.Current != 1 || len(h.Events) != 3 || h.Events[2].Policy == "" {
				t.Fatal("completed work was lost when the caller disconnected")
			}
			tryAccess{t, m, id}.want(!amend, "github:contents:write", "acme/widgets@dev")
			if !amend && calls.Load() != 1 {
				t.Fatal("retry repeated the same policy write")
			}
		})
	}
}

func historyFor(t *testing.T, m *Manager, id Identity) PolicyHistory {
	t.Helper()
	c, err := m.getCore()
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	s := c.active[id.ID()]
	c.mu.Unlock()
	if s == nil {
		t.Fatal("no live history")
	}
	h, err := m.PolicyHistory(t.Context(), s.id, m.Config().Owner)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestPolicyHistoryOnlyApprovedMessagesAndWrites(t *testing.T) {
	var calls atomic.Int32
	m, id := messageFixture(t, nil, func(_ []string) string {
		if calls.Add(1) == 1 {
			return firstPolicy
		}
		return firstPolicy + "\n" + `allow() :- request("git.push", "github.com/acme/widgets", "test").`
	})
	one, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: firstMessage})
	if err != nil {
		t.Fatal(err)
	}
	view, err := m.ReviewRequest(t.Context(), one.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PolicyHistory(t.Context(), view.SessionID, "mallory"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("other owner: %v", err)
	}
	if h := historyFor(t, m, id); len(h.Events) != 0 || calls.Load() != 0 {
		t.Fatal("pending message published")
	}
	approveIntentForTest(t, m, one.RequestID, "alice")
	two, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "decline this"})
	if err != nil {
		t.Fatal(err)
	}
	view, err = m.ReviewRequest(t.Context(), two.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DeclineRequest(viewApproveCtx(t.Context(), view), two.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	check := tryAccess{t, m, id}
	for _, branch := range []string{"dev", "dev", "test"} {
		check.want(true, "github:contents:write", "acme/widgets@"+branch)
	}
	h := historyFor(t, m, id)
	if h.Current != 2 || len(h.Events) != 5 || h.Events[0].Text != firstMessage || h.Events[1].Operation != "git.push" ||
		h.Events[1].Request != `request("git.push", "github.com/acme/widgets", "dev")` ||
		h.Events[2].Revision != 1 || !strings.Contains(h.Events[2].Policy, "dev") ||
		h.Events[3].Operation != "git.push" || h.Events[4].Revision != 2 || !strings.Contains(h.Events[4].Policy, "test") || calls.Load() != 2 {
		t.Fatalf("got history %+v, calls %d", h, calls.Load())
	}
	h.Events[2].Policy = "changed"
	if again := historyFor(t, m, id); again.Events[2].Policy == "changed" || again.Sequence != h.Sequence {
		t.Fatal("history is mutable or reading it wrote a policy")
	}
}

func TestPolicyHistoryManualPolicyEnds(t *testing.T) {
	for _, path := range []string{"timer", "prune", "revoke"} {
		t.Run(path, func(t *testing.T) {
			now, advance := reviewTestClock()
			m, _, id := newIntentTestManager(t, intentTestConfig(t, "https://example.com/v1/responses"), nil, now)
			askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
			start := now()
			manual := askPolicy(t, m, id, CreateIntentInput{Policy: readAndPush, Lifetime: "30m", Refresh: new(false)})
			c, err := m.getCore()
			if err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			s := c.active[id.ID()]
			it := s.intents[manual]
			c.mu.Unlock()
			wantAt, wantSource := start.Add(30*time.Minute), "Manual Policy Expired"
			switch path {
			case "timer":
				// Wake the real timer after the deadline, before reading history.
				c.mu.Lock()
				advance(40 * time.Minute)
				c.scheduleIntentExpiryLocked(s, it, now())
				c.mu.Unlock()
				select {
				case <-it.ctx.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("expiry timer did not end the policy")
				}
			case "prune":
				advance(time.Hour)
			case "revoke":
				advance(5 * time.Minute)
				wantAt, wantSource = now(), "Manual Policy Revoked"
				ctx := WithActorIdentity(t.Context(), "https://idp.example.com", "alice")
				if err := m.RevokeIntent(ctx, s.id, manual, "alice", nil); err != nil {
					t.Fatal(err)
				}
			}
			h := historyFor(t, m, id)
			if len(h.Events) != 3 || h.Events[0].Source != "Approved Message" || !h.Events[1].Manual ||
				h.Events[1].Revision != 1 || h.Events[2].RelatedRevision != 1 || h.Events[2].Revision != 0 ||
				h.Events[2].Source != wantSource || !h.Events[2].At.Equal(wantAt) {
				t.Fatalf("unexpected history: %+v", h.Events)
			}
		})
	}
}

func TestPolicyHistoryWhileWriting(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	m, id := messageFixture(t, nil, func(_ []string) string { close(started); <-finish; return firstPolicy })
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	pair := concPair(t, "github:contents:write", "acme/widgets@dev")
	done := make(chan error, 1)
	go func() {
		_, err := m.Authorize(WithGitHubOperation(t.Context(), "git.push", nil), id, pair)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal("no model call", err)
	case <-time.After(5 * time.Second):
		close(finish)
		t.Fatal("no model call")
	}
	h := historyFor(t, m, id)
	close(finish)
	if len(h.Events) != 3 || h.Events[1].Operation != "git.push" || !h.Events[2].Pending || h.Events[2].Revision != 0 || h.Current != 0 {
		t.Fatalf("while writing: %+v", h)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	next := historyFor(t, m, id)
	if next.Sequence <= h.Sequence || len(next.Events) != 3 || next.Events[2].Pending || next.Current != 1 {
		t.Fatalf("after writing: %+v", next)
	}
}

func TestHistoryKeepsLivePolicyLinks(t *testing.T) {
	var h policyTimeline
	at := time.Now()
	policy := strings.Repeat("x", 32<<10)
	for range maxPoliciesPerIdentity {
		h.write(at, policy, true)
	}
	current := h.write(at, policy, false)
	for range maxHistoryEvents + 1 {
		h.record(PolicyEvent{At: at, Text: strings.Repeat("a", MaxIntentBytes)})
	}
	if h.bytes > maxHistoryBytes || len(h.Events) > maxHistoryEvents || len(h.Events) < current {
		t.Fatal("policy links exceeded history limits or were lost")
	}
	for i := range current {
		if h.Events[i].Revision != i+1 {
			t.Errorf("missing active revision %d", i+1)
		}
	}
	h.record(PolicyEvent{At: at, Source: "Manual Policy Revoked", RelatedRevision: 1})
	for range maxHistoryEvents {
		h.record(PolicyEvent{At: at, Text: "new"})
	}
	if h.Events[0].Revision != 2 || len(h.Events) != maxHistoryEvents {
		t.Fatal("retained a revoked policy at the expense of newer events")
	}
}

func TestHistoryOmissionRequiresVisibleActivity(t *testing.T) {
	var h policyTimeline
	turns := []convscope.Turn{{Author: convscope.Parent, Text: "earliest"}}
	for range maxHistoryEvents - 1 {
		turns = append(turns, convscope.Turn{Author: convscope.Other}, convscope.Turn{Author: convscope.Child, Text: "repeat"})
	}
	h.observe(conversationEvents(turns))
	if h.Truncated || len(h.Events) != maxHistoryEvents || h.Events[0].Text != "earliest" {
		t.Fatal("hidden messages counted toward the display limit")
	}
	turns = append(turns, convscope.Turn{Author: convscope.Parent, Text: "latest"})
	events, truncated := conversationEvents(turns)
	if !truncated || len(events) != maxHistoryEvents {
		t.Fatal("an initial read of a long conversation should indicate omitted messages")
	}
	h.observe(events, truncated)
	if !h.Truncated || len(h.Events) != maxHistoryEvents || h.Events[0].Text != "repeat" || h.Events[maxHistoryEvents-1].Text != "latest" {
		t.Fatal("the latest message should displace exactly one earlier message")
	}
}

func TestPolicyHistoryBounded(t *testing.T) {
	var h policyTimeline
	at := time.Now()
	h.write(at, "allow().", false)
	for range maxHistoryEvents + 10 {
		h.record(PolicyEvent{At: at, Text: strings.Repeat("x", MaxIntentBytes)})
	}
	if !h.Truncated || h.bytes > maxHistoryBytes || len(h.Events) > maxHistoryEvents || h.Events[0].Revision != 1 {
		t.Fatal("did not preserve the current policy when limiting history")
	}
	if h.write(at, "deny().", false) != 2 {
		t.Error("a version number was reused")
	}
}
