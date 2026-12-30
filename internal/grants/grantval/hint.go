package grantval

// IntentHint directs agents back to the tool that can request an automatic decision.
const IntentHint = `submit an intent with bx intent "...", wait for approval with bx wait, then retry the operation`

// Ask says how an agent can get what the policy of its client did not allow it.
type Ask string

const (
	AskPolicy    Ask = "policy"     // a person can approve a policy for it
	AskIntent    Ask = "intent"     // an approved intent could cover it
	AskNewIntent Ask = "new_intent" // the approved intent does not cover it
	AskPaused    Ask = "paused"     // only a new user message can resume the policy
	AskNobody    Ask = "nobody"
)

// Text returns the words for it, or those for AskNobody if a is unknown.
func (a Ask) Text() string {
	switch a {
	case AskPolicy:
		return "the owner can approve a Datalog policy for this operation. See bx docs policy, submit it with bx request --policy <file> and wait with bx wait"
	case AskIntent:
		return IntentHint
	case AskNewIntent:
		return "the approved messages do not cover it. If the task has changed, send a follow-up with bx intent and wait for approval with bx wait"
	case AskPaused:
		return "the automatic policy is paused after inactivity. A new user message in the linked conversation or a newly approved message can resume it"
	}
	return "Baxter policy denies this request. Tell the user"
}
