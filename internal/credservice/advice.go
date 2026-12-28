package credservice

import (
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/termtext"
)

// PairAdvice says what an agent can do about a pair it lacks.
type PairAdvice struct {
	// Refused is set when Baxter policy would refuse a request for the
	// pair: no rule approves it automatically and no approver may approve it.
	Refused bool
	// RequiresIntent is set when the pair is reachable only through an
	// approvers: decider rule (no standing access, no approval-free rule, no
	// human approver) and the session has no live approved intent covering it.
	RequiresIntent bool
	// MaxRedemptions is the redemption budget to request a raw secret
	// with: zero (no budget) unless only access entries that configure
	// max-redemptions would grant it, then one of their caps.
	MaxRedemptions int
	// Alternative is an allowed pair that serves the same purpose when the
	// pair is refused, such as a branch under the agent's own prefix or the
	// same raw secret with a redemption budget. It is the zero Pair when
	// there is none.
	Alternative grants.Pair
	// AlternativeMaxRedemptions is the redemption budget to request
	// Alternative with; zero for anything but a raw secret.
	AlternativeMaxRedemptions int
	// AlternativeStanding is set when standing access covers Alternative:
	// the agent uses it without gw add.
	AlternativeStanding bool
	// Ask is set, together with Refused, if a policy decides about the client.
	Ask grantval.Ask
}

// HasAlternative reports whether a names an allowed alternative pair.
func (a PairAdvice) HasAlternative() bool { return a.Alternative.Permission != "" }

// NeedFor returns the wire form of a missing pair with the policy advice
// for it: the pair to `gw add`, or, when policy refuses it, that the agent
// must ask the human and the allowed alternative if there is one. A raw
// secret is named with the redemption budget the configured rule needs.
func NeedFor(pair grants.Pair, advice PairAdvice) GrantNeed {
	need := GrantNeed{
		Ask:            advice.Ask,
		Permission:     pair.Permission,
		Target:         pair.Target.String(),
		Refused:        advice.Refused,
		RequiresIntent: advice.RequiresIntent,
		MaxRedemptions: advice.MaxRedemptions,
	}
	if advice.Refused && advice.HasAlternative() {
		alt := advice.Alternative
		need.Alternative = &GrantNeed{
			Permission:     alt.Permission,
			Target:         alt.Target.String(),
			MaxRedemptions: advice.AlternativeMaxRedemptions,
			Standing:       advice.AlternativeStanding,
		}
	}
	return need
}

// AdviceText describes the only remediation the policy permits.
func (n GrantNeed) AdviceText() string { return n.Ask.Text() }

// Needs returns the wire form of every pair e names, with its advice.
func (e *MissingGrantError) Needs() []GrantNeed {
	pairs := e.MissingPairs()
	needs := make([]GrantNeed, len(pairs))
	for i, p := range pairs {
		needs[i] = NeedFor(p, e.AdviceFor(i))
	}
	return needs
}

// adviseLocked returns the advice for one pair the principal lacks under
// the current config. Callers hold c.mu.
func (c *memoryCore) adviseLocked(p agentpki.SealedPrincipal, pair grants.Pair) PairAdvice {
	ask := grantval.AskNobody
	if s := c.active[p.ID()]; s != nil && s.asks[pair] != "" {
		ask = s.asks[pair]
	}
	return PairAdvice{Refused: ask == grantval.AskNobody, Ask: ask}
}

// needLocked returns the wire form of a pair the principal lacks, with
// policy advice. Callers hold c.mu.
func (c *memoryCore) needLocked(p agentpki.SealedPrincipal, pair grants.Pair) GrantNeed {
	return NeedFor(pair, c.adviseLocked(p, pair))
}

// AdviseSession returns the policy advice for a pair the agent of the live
// session sessionID lacks, or no advice when the session is gone.
func (m *Manager) AdviseSession(sessionID string, pair grants.Pair) PairAdvice {
	c, err := m.getCore()
	if err != nil {
		return PairAdvice{}
	}
	c.mu.Lock()
	defer c.unlock()
	s := c.sessionsByID[sessionID]
	if s == nil {
		return PairAdvice{}
	}
	return c.adviseLocked(s.principal, pair)
}

// missingGrantLocked builds the MissingGrantError for pairs the session
// lacks, with policy advice for each. Callers hold c.mu.
func (c *memoryCore) missingGrantLocked(s *sessionState, pairs []grants.Pair) *MissingGrantError {
	return c.principalMissingGrantLocked(s.principal, pairs)
}

// principalMissingGrantLocked builds the MissingGrantError for pairs the
// principal lacks, with policy advice for each. Callers hold c.mu.
func (c *memoryCore) principalMissingGrantLocked(principal agentpki.SealedPrincipal, pairs []grants.Pair) *MissingGrantError {
	e := &MissingGrantError{Pair: pairs[0], Pairs: pairs, Advice: make([]PairAdvice, len(pairs))}
	for i, p := range pairs {
		e.Advice[i] = c.adviseLocked(principal, p)
	}
	return e
}

// MissingGrantMessage names the denied target and the policy's next step.
func MissingGrantMessage(pair grants.Pair, advice PairAdvice) string {
	return "Baxter: access denied for " + termtext.EscapeDisplayName(pair.String()) + ". " + advice.Ask.Text()
}

// WithoutAlternatives returns a copy of e naming no alternative pairs, for
// pairs whose target the operation fixes (such as the base branch of a
// merge), where an allowed pair on another target would not serve.
func (e *MissingGrantError) WithoutAlternatives() *MissingGrantError {
	pairs := e.MissingPairs()
	out := &MissingGrantError{Pair: e.Pair, Pairs: slices.Clone(pairs), Advice: make([]PairAdvice, len(pairs))}
	for i := range pairs {
		a := e.AdviceFor(i)
		out.Advice[i] = PairAdvice{Refused: a.Refused, MaxRedemptions: a.MaxRedemptions, Ask: a.Ask}
	}
	return out
}

// WithRepoSpelling returns a copy of e with every pair and alternative
// naming the repository as the agent wrote it, for errors shown back to the
// agent.
func (e *MissingGrantError) WithRepoSpelling(owner, repo string) *MissingGrantError {
	pairs := e.MissingPairs()
	out := &MissingGrantError{Pairs: make([]grants.Pair, len(pairs)), Advice: make([]PairAdvice, len(pairs))}
	for i, p := range pairs {
		out.Pairs[i], out.Advice[i] = WithRepoSpelling(p, e.AdviceFor(i), owner, repo)
	}
	out.Pair = out.Pairs[0]
	return out
}

// WithRepoSpelling returns pair and advice with the repository spelled as
// the agent wrote it, for messages shown back to the agent.
func WithRepoSpelling(pair grants.Pair, advice PairAdvice, owner, repo string) (grants.Pair, PairAdvice) {
	if strings.HasPrefix(pair.Permission, "git:") {
		return pair, advice
	}
	pair.Target.Owner, pair.Target.Repo = owner, repo
	if advice.HasAlternative() {
		advice.Alternative.Target.Owner, advice.Alternative.Target.Repo = owner, repo
	}
	return pair, advice
}
