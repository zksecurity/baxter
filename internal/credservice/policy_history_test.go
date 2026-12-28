package credservice

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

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
	h, err := m.PolicyHistory(t.Context(), s.id, "alice")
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
			askPolicy(t, m, id, CreateIntentInput{Text: firstMessage, Lifetime: "2h"})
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
