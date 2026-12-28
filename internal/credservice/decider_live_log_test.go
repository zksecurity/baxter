//go:build live_decider

package credservice

import (
	"bufio"
	"encoding/json"
	"io"
	"slices"

	"github.com/zksecurity/baxter/internal/decider"
)

// loggedDecision is an automatic decision as the log tells it, with what a person did afterwards.
type loggedDecision struct {
	ID, Session, Method string
	Input               decider.Input
	Approved            bool
	// Omitted names what the log leaves out of the request. Such a decision cannot be made again.
	Omitted []string
	// Person is "allowed" or "declined" if a person decided on the same access after the refusal,
	// and "revoked" if a person ended the grant. It is a hint, not the right answer.
	Person string
}

// readDecisionLog reads the automatic decisions from a log written with -log-dir.
func readDecisionLog(r io.Reader) ([]*loggedDecision, error) {
	type access struct{ Permission, Target string }
	type line struct {
		Msg, Session, Intent, Request, Grant, Method string
		Text                                         string
		DecisionID                                   string              `json:"decision_id"`
		Asked                                        decider.RequestInfo `json:"decider_request"`
		Known                                        decider.Known
		Approved                                     bool
		Omitted                                      []string
		Pairs                                        []access
	}
	var out []*loggedDecision
	intents := map[string]string{}
	byID, byGrant := map[string]*loggedDecision{}, map[string]*loggedDecision{}
	asked := map[string][]access{} // by request
	byPerson := map[string]bool{}  // grants
	answered := func(session, answer string, pairs []access) {
		for _, d := range out {
			if d.Session == session && !d.Approved && slices.Contains(pairs, access{d.Input.Request.Permission, d.Input.Request.Target}) {
				d.Person = answer
			}
		}
	}
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, 16<<20)
	for lines.Scan() {
		var kind struct{ Msg string }
		if json.Unmarshal(lines.Bytes(), &kind) != nil {
			continue // half a line
		}
		switch kind.Msg {
		case "request_detail", "auto_decision_detail", "grant_auto_approved", "grant_approved", "grant_detail", "request_declined", "grant_revoked":
		default:
			continue
		}
		var l line
		if err := json.Unmarshal(lines.Bytes(), &l); err != nil {
			return nil, err
		}
		switch l.Msg {
		case "request_detail":
			asked[l.Request] = l.Pairs
			if l.Intent != "" {
				intents[l.Intent] = l.Text
			}
		case "auto_decision_detail":
			d := &loggedDecision{ID: l.DecisionID, Session: l.Session, Method: l.Method, Approved: l.Approved, Omitted: l.Omitted,
				Input: decider.Input{Intent: intents[l.Intent], Request: l.Asked, Known: l.Known}}
			out, byID[d.ID] = append(out, d), d
		case "grant_auto_approved":
			if d := byID[l.DecisionID]; d != nil {
				byGrant[l.Grant] = d
			}
		case "grant_approved":
			byPerson[l.Grant] = true
		case "grant_detail":
			if byPerson[l.Grant] {
				answered(l.Session, "allowed", l.Pairs)
			}
		case "request_declined":
			answered(l.Session, "declined", asked[l.Request])
		case "grant_revoked":
			if d := byGrant[l.Grant]; d != nil {
				d.Person = "revoked"
			}
		}
	}
	return out, lines.Err()
}
