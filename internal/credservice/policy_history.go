package credservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/convscope/t3chat"
	"github.com/zksecurity/baxter/internal/decider"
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
	Library *convscope.Library `json:"-"`
	// Management controls are derived from the live session on read. A
	// history entry alone never makes an approval revocable.
	SessionID     string       `json:"-"`
	LiveApprovals []IntentView `json:"-"`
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

// A history belongs to one enrollment, across sessions. The version
// counter never goes backwards, including when old entries are discarded.
// The conversation is read by the decision path only, never by the UI.
type policyTimeline struct {
	PolicyHistory
	bytes, revision int
	writing         time.Time
	activeManual    map[int]bool // Derived only from live approvals.
	seen            map[[32]byte]struct{}
	activity        policyActivity
	summary         convscope.SummaryCheckpoint
	cursor          t3chat.Cursor
	cursorVersion   uint64
	cursorDirty     bool
	id              string
	savedThrough    uint64
	evicted         []uint64
	pending         map[string]*policyTimeline
}

func (h *policyTimeline) changed() {
	if h.pending != nil {
		h.pending[h.id] = h
	}
}

func (h *policyTimeline) setSummary(cp convscope.SummaryCheckpoint) {
	if h.summary != cp {
		h.summary = cp
		h.changed()
	}
}

func (h *policyTimeline) setCursor(next t3chat.Cursor) {
	if next.Format == h.cursor.Format && next.ThreadID == h.cursor.ThreadID && slices.Equal(next.Items, h.cursor.Items) {
		return
	}
	h.cursor = next
	h.cursorVersion++
	h.cursorDirty = true
	h.changed()
}

func (h *policyTimeline) resetConversation() {
	h.setSummary(convscope.SummaryCheckpoint{})
	h.setCursor(t3chat.Cursor{})
}

func (h *policyTimeline) selectPolicy(revision int) {
	if h.Current != revision {
		h.Current = revision
		h.Sequence++
		h.changed()
	}
}

func (h *policyTimeline) record(e PolicyEvent) {
	if e.RelatedRevision > 0 {
		delete(h.activeManual, e.RelatedRevision)
	}
	h.changed()
	h.Sequence++
	e.Key = h.Sequence
	h.Events = append(h.Events, e)
	h.bytes += len(e.Text) + len(e.Policy) + len(e.Request)
	for len(h.Events) > maxHistoryEvents || h.bytes > maxHistoryBytes {
		// The active grant list links to these revisions. The current
		// policy and up to 16 manual policies (32 KiB each) fit within
		// both limits. Discard the oldest unlinked entry first.
		i := slices.IndexFunc(h.Events, func(item PolicyEvent) bool {
			return item.Revision == 0 || item.Revision != h.Current && !h.activeManual[item.Revision]
		})
		if i < 0 {
			i = 0 // Defensive fallback if the limits change.
		}
		old := h.Events[i]
		if old.Key <= h.savedThrough {
			h.evicted = append(h.evicted, old.Key)
		}
		h.bytes -= len(old.Text) + len(old.Policy) + len(old.Request)
		h.Events = slices.Delete(h.Events, i, i+1)
		h.Truncated = true
	}
}

func (h *policyTimeline) keepManual(revision int) {
	if h.activeManual == nil {
		h.activeManual = make(map[int]bool)
	}
	h.activeManual[revision] = true
}

func (h *policyTimeline) write(at time.Time, policy string, manual bool) int {
	h.revision++
	if manual {
		h.keepManual(h.revision)
	} else {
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
		h.changed()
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

func conversationEvents(turns []convscope.Turn) ([]observedTurn, bool) {
	var events []observedTurn
	// Count only messages we can display. Other T3 items neither evict
	// visible messages nor establish that an earlier one was omitted.
	truncated := false
	for i, t := range slices.Backward(turns) {
		source := "Agent Message"
		switch t.Author {
		case convscope.Parent:
			source = "User Message"
		case convscope.Child:
		default:
			continue
		}
		if len(events) == maxHistoryEvents {
			truncated = true
			break
		}
		event := PolicyEvent{At: t.At, Origin: "T3", Source: source, Text: t.Text}
		if len(event.Text) > MaxIntentBytes {
			event.Text = strings.ToValidUTF8(event.Text[:MaxIntentBytes], "") + "…"
		}
		// The position disambiguates repeated messages at an identical time.
		digest := sha256.Sum256([]byte(strconv.Itoa(i) + "\x00" + t.At.UTC().Format(time.RFC3339Nano) + "\x00" + source + "\x00" + t.Text))
		events = append(events, observedTurn{digest, event})
	}
	slices.Reverse(events)
	return events, truncated
}

func (h *policyTimeline) observe(turns []observedTurn, truncated bool) {
	if truncated && !h.Truncated {
		h.Truncated = true
		h.Sequence++
		h.changed()
	}
	seen := make(map[[32]byte]struct{}, len(turns))
	for _, turn := range turns {
		if _, ok := h.seen[turn.digest]; !ok {
			h.record(turn.event)
		}
		seen[turn.digest] = struct{}{}
	}
	if !maps.Equal(h.seen, seen) {
		h.seen = seen
		h.changed()
	}
}

type observedConversation struct {
	convscope.Conversation
	timing  *decider.PolicyTiming
	observe func([]observedTurn, bool, time.Time) bool
}

func (o observedConversation) Turns(ctx context.Context) ([]convscope.Turn, error) {
	start := time.Now()
	turns, err := o.Conversation.Turns(ctx)
	if o.timing != nil {
		o.timing.Reads++
		o.timing.Conversation += time.Since(start)
		if err != nil {
			o.timing.ConversationFailed = true
			o.timing.ConversationTimeout = errors.Is(err, context.DeadlineExceeded)
		}
	}
	if err == nil {
		// The last user message can predate the bounded display history.
		var user time.Time
		for _, t := range turns {
			if t.Author == convscope.Parent && t.At.After(user) && strings.TrimSpace(t.Text) != "" {
				user = t.At
			}
		}
		events, truncated := conversationEvents(turns)
		if !o.observe(events, truncated, user) {
			return nil, errPolicyPaused
		}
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
	s := c.sessionsByID[id] // Also accept a link from an open, older page.
	if s == nil && id != "" {
		for _, candidate := range c.sessionsByID {
			if candidate.history.id == id {
				s = candidate
				break
			}
		}
	}
	var out PolicyHistory
	if s != nil && c.pruneSessionLocked(s, c.now().UTC()) {
		out = s.history.PolicyHistory
		out.Agent, out.Client = s.principal.Name(), s.client
		out.Events = slices.Clone(out.Events)
		out.SessionID = s.id
		actor, _ := actorIdentityFromContext(ctx)
		for _, id := range s.intentOrder {
			if it := s.intents[id]; it != nil && it.isLive(c.now()) {
				out.LiveApprovals = append(out.LiveApprovals, it.view(actor))
			}
		}
		if !s.history.writing.IsZero() {
			out.Events = append(out.Events, PolicyEvent{At: s.history.writing, Pending: true})
		}
	} else {
		out, err = c.idleHistoryLocked(id)
		if err != nil {
			return PolicyHistory{}, err
		}
	}
	out.Library = c.displayConfig.Library
	slices.SortStableFunc(out.Events, func(a, b PolicyEvent) int { return a.At.Compare(b.At) })
	return out, nil
}
