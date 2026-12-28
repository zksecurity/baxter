package credservice

import (
	"context"
	"crypto/sha256"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
)

// PolicyEvent is for the owner. Never include these entries in an agent
// response or in the audit log. Text and Datalog are untrusted.
type PolicyEvent struct {
	At                               time.Time
	Source, Origin                   string
	Text, Policy, Operation, Request string
	Key                              uint64
	Revision                         int
	RelatedRevision                  int // The manual policy that expired or was revoked.
	Manual, Pending                  bool
}

type PolicyHistory struct {
	Library       *convscope.Library `json:"-"`
	Agent, Client string
	Events        []PolicyEvent
	Current       int
	Truncated     bool
	Sequence      uint64
}

const (
	maxHistoryEvents = 512
	maxHistoryBytes  = 1 << 20
)

// A history belongs to a single live enrollment session. The version
// counter never goes backwards, including when old entries are discarded.
// The conversation is read by the decision path only, never by the UI.
type policyTimeline struct {
	PolicyHistory
	bytes, revision int
	writing         time.Time
	seen            map[[32]byte]struct{}
}

func (h *policyTimeline) selectPolicy(revision int) {
	if h.Current != revision {
		h.Current = revision
		h.Sequence++
	}
}

func (h *policyTimeline) record(e PolicyEvent) {
	h.Sequence++
	e.Key = h.Sequence
	h.Events = append(h.Events, e)
	h.bytes += len(e.Text) + len(e.Policy) + len(e.Request)
	for len(h.Events) > maxHistoryEvents || h.bytes > maxHistoryBytes {
		i := 0
		if h.Current != 0 && h.Events[0].Revision == h.Current {
			i++
		}
		old := h.Events[i]
		h.bytes -= len(old.Text) + len(old.Policy) + len(old.Request)
		h.Events = slices.Delete(h.Events, i, i+1)
		h.Truncated = true
	}
}

func (h *policyTimeline) write(at time.Time, policy string, manual bool) int {
	h.revision++
	if !manual {
		h.selectPolicy(h.revision)
	}
	h.record(PolicyEvent{At: at, Revision: h.revision, Policy: policy, Manual: manual})
	return h.revision
}

func (h *policyTimeline) approved(it *intentState) {
	if it.text != "" {
		h.record(PolicyEvent{At: it.approvedAt, Source: "Approved Message", Text: it.text})
	}
	if it.policy != "" {
		it.policyVersion = h.write(it.approvedAt, it.policy, true)
	}
}

// Record a model request once, even if the agent has to correct a first
// answer. A pending write has no link until it produces a checked policy.
func (h *policyTimeline) begin(at time.Time, op, request string) {
	if h.writing.IsZero() {
		h.record(PolicyEvent{At: at, Operation: op, Request: request})
		h.writing = at
	}
}

func (h *policyTimeline) finish(at time.Time, status string) {
	if !h.writing.IsZero() {
		h.writing = time.Time{}
		h.Sequence++
		if status != "" {
			h.record(PolicyEvent{At: at, Source: status})
		}
	}
}

// A T3 read contains the entire conversation. Keep just a bounded tail
// for display and deduplicate consecutive reads, including a recheck made
// after waiting for the model. Never render tool output as a user message.
type observedTurn struct {
	digest [32]byte
	event  PolicyEvent
}

func conversationEvents(turns []convscope.Turn) []observedTurn {
	var events []observedTurn
	start := max(0, len(turns)-maxHistoryEvents)
	for i, t := range turns[start:] {
		source := "Agent Message"
		switch t.Author {
		case convscope.Parent:
			source = "User Message"
		case convscope.Child:
		default:
			continue
		}
		event := PolicyEvent{At: t.At, Origin: "T3", Source: source, Text: t.Text}
		if len(event.Text) > MaxIntentBytes {
			event.Text = strings.ToValidUTF8(event.Text[:MaxIntentBytes], "") + "…"
		}
		// The position disambiguates repeated messages at an identical time.
		digest := sha256.Sum256([]byte(strconv.Itoa(start+i) + "\x00" + t.At.UTC().Format(time.RFC3339Nano) + "\x00" + source + "\x00" + t.Text))
		events = append(events, observedTurn{digest, event})
	}
	return events
}

func (h *policyTimeline) observe(turns []observedTurn, truncated bool) {
	if truncated && !h.Truncated {
		h.Truncated = true
		h.Sequence++
	}
	seen := make(map[[32]byte]struct{}, len(turns))
	for _, turn := range turns {
		if _, ok := h.seen[turn.digest]; !ok {
			h.record(turn.event)
		}
		seen[turn.digest] = struct{}{}
	}
	h.seen = seen
}

type observedConversation struct {
	convscope.Conversation
	observe func([]observedTurn, bool)
}

func (o observedConversation) Turns(ctx context.Context) ([]convscope.Turn, error) {
	turns, err := o.Conversation.Turns(ctx)
	if err == nil {
		o.observe(conversationEvents(turns), len(turns) > maxHistoryEvents)
	}
	return turns, err
}

// PolicyHistory only reads local state. Opening this page cannot fetch
// a conversation, contact a model or change the lifetime of an approval.
func (m *Manager) PolicyHistory(ctx context.Context, id, owner string) (PolicyHistory, error) {
	c, err := m.getCore()
	if err != nil {
		return PolicyHistory{}, err
	}
	c.mu.Lock()
	defer c.unlock()
	if _, err := checkActorSessionOnce(ctx, nil); err != nil {
		return PolicyHistory{}, err
	}
	if !c.cfg.IsOwner(owner) {
		return PolicyHistory{}, ErrNotAuthorized
	}
	s := c.sessionsByID[id]
	if s == nil || !c.pruneSessionLocked(s, c.now().UTC()) {
		return PolicyHistory{}, ErrInvalidSession
	}
	out := s.history.PolicyHistory
	out.Library = c.cfg.Library
	out.Agent, out.Client = s.principal.Name(), s.client
	out.Events = slices.Clone(out.Events)
	if !s.history.writing.IsZero() {
		out.Events = append(out.Events, PolicyEvent{At: s.history.writing, Pending: true})
	}
	slices.SortStableFunc(out.Events, func(a, b PolicyEvent) int { return a.At.Compare(b.At) })
	return out, nil
}
