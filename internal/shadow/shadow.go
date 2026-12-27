// Package shadow tries out the Datalog policies on the requests that Baxter decides. It only
// writes down what they would have said. Nothing here can change a decision: Baxter hands over
// a copy of each one after it was made, and never waits.
package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

const (
	maxWaiting       = 64               // decisions that wait for one agent
	maxAgents        = 200              // agents at the same time
	maxConversations = 10_000           // agents whose conversation is known
	maxUsed          = 500              // uses that a policy can count
	sameWithin       = 10 * time.Second // the same request again is not a new one
	agentIdle        = 12 * time.Hour
)

// Decision is what Baxter decided.
type Decision struct {
	At      time.Time
	AgentID string // the principal ID
	Agent   string // its name
	Client  string
	Request requestinfo.RequestInfo
	Allowed bool
	By      string // what allowed it, such as "standing"
}

// Reader reads a conversation of one chat program.
type Reader func(ctx context.Context, id string) ([]convscope.Turn, error)

// Options configure a Recorder.
type Options struct {
	Dir string // where the log goes
	// Policies are those of the clients.
	Policies map[string]string
	// Agent and Readers belong together. Without them, only the policies are tried.
	Agent           convscope.PermissionAgent
	Readers         map[string]Reader // by the name of the program, such as "t3code"
	MaxCallsPerHour int
	Configured      map[string][]string
	Warn            func(event string, args ...any)
}

// Recorder tries out policies. A nil Recorder does nothing.
type Recorder struct {
	opts    Options
	log     *logFile
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	dropped atomic.Int64

	mu            sync.Mutex
	closed        bool
	agents        map[string]*agent
	conversations map[string]string // by principal ID
	calls         []time.Time       // of the model, in the last hour
}

// New starts a Recorder, or returns an error if it cannot write its log.
func New(opts Options) (*Recorder, error) {
	log, err := openLog(opts.Dir)
	if err != nil {
		return nil, err
	}
	if opts.Warn == nil {
		opts.Warn = func(string, ...any) {}
	}
	r := &Recorder{opts: opts, log: log, agents: map[string]*agent{}, conversations: map[string]string{}}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	return r, nil
}

// Close stops all work. It does not wait for the model.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.cancel()
	go func() {
		r.wg.Wait()
		r.log.close()
	}()
}

var conversationID = regexp.MustCompile(`^[a-z0-9]{1,32}:[A-Za-z0-9_-]{1,128}$`)

// Converses notes which conversation an agent says it has. It can say anything. That is good
// enough to try out a policy, but not to decide with it.
func (r *Recorder) Converses(agentID, conversation string) {
	if r == nil || !conversationID.MatchString(conversation) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, known := r.conversations[agentID]; known || len(r.conversations) < maxConversations {
		r.conversations[agentID] = conversation
	}
}

// Observe takes a decision. It returns at once, and drops what is too much.
func (r *Recorder) Observe(d Decision) {
	if r == nil {
		return
	}
	d.Request.Workflow = slices.Clone(d.Request.Workflow)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	a := r.agents[d.AgentID]
	if a == nil {
		if len(r.agents) >= maxAgents {
			r.dropped.Add(1)
			return
		}
		a = &agent{recorder: r, id: d.AgentID, waiting: make(chan Decision, maxWaiting), recent: map[string]time.Time{}}
		r.agents[d.AgentID] = a
		r.wg.Go(a.work)
	}
	if a.repeats(d) {
		return
	}
	select {
	case a.waiting <- d:
	default:
		r.dropped.Add(1)
	}
}

// agent tries out the policies for one agent, one decision after the other.
type agent struct {
	recorder *Recorder
	id       string
	waiting  chan Decision
	recent   map[string]time.Time // guarded by recorder.mu

	session      *convscope.Session
	conversation string
	turns        []convscope.Turn
	used         []convscope.Use
	// What happened during one decision.
	run     *convscope.Run
	left    []string // rules that the permission agent had no reason for
	failure error
	called  int
	at      time.Time
}

// repeats reports whether the same was just decided. Programs often ask several times.
func (a *agent) repeats(d Decision) bool {
	key, _ := json.Marshal([]any{d.Request, d.Allowed})
	for k, at := range a.recent {
		if d.At.Sub(at) > sameWithin {
			delete(a.recent, k)
		}
	}
	_, again := a.recent[string(key)]
	a.recent[string(key)] = d.At
	return again
}

func (a *agent) work() {
	r := a.recorder
	idle := time.NewTimer(agentIdle)
	defer idle.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case d := <-a.waiting:
			idle.Reset(agentIdle)
			if err := r.log.write(a.try(r.ctx, d)); err != nil && r.ctx.Err() == nil {
				r.opts.Warn("shadow_log_failed")
			}
		case <-idle.C:
			r.mu.Lock()
			if len(a.waiting) == 0 {
				delete(r.agents, a.id)
				r.mu.Unlock()
				return
			}
			r.mu.Unlock()
			idle.Reset(agentIdle)
		}
	}
}

// Answers of the policies.
const (
	Allow   = "allow"
	Refuse  = "refuse"
	Ask     = "ask"     // a person
	Unknown = "unknown" // it could not be tried
)

// Entry is one line of the log.
type Entry struct {
	At           time.Time               `json:"at"`
	Agent        string                  `json:"agent"`
	Client       string                  `json:"client"`
	Conversation string                  `json:"conversation,omitempty"`
	Operation    []string                `json:"operation"`
	Request      requestinfo.RequestInfo `json:"request"`
	Allowed      bool                    `json:"allowed"` // by Baxter, today
	By           string                  `json:"by,omitempty"`
	Answer       string                  `json:"answer"` // of the policies
	AnswerBy     string                  `json:"answer_by,omitempty"`
	Error        string                  `json:"error,omitempty"`
	Goal         string                  `json:"goal,omitempty"`
	Policy       string                  `json:"policy,omitempty"` // of the permission agent
	LeftOut      []string                `json:"left_out,omitempty"`
	ModelCalls   int                     `json:"model_calls,omitempty"`
	Dropped      int64                   `json:"dropped,omitempty"` // decisions that were not tried before this one
}

// try asks the policies about d, as Baxter would if they decided.
func (a *agent) try(ctx context.Context, d Decision) Entry {
	r := a.recorder
	r.mu.Lock()
	conversation := r.conversations[a.id]
	r.mu.Unlock()
	e := Entry{At: d.At, Agent: d.Agent, Client: d.Client, Conversation: conversation, Request: d.Request, Allowed: d.Allowed, By: d.By, Dropped: r.dropped.Swap(0)}
	op, args, risky, err := convscope.NameRequest(d.Request)
	if err != nil {
		e.Answer, e.Error = Refuse, err.Error()
		return e
	}
	e.Operation = append([]string{op}, args...)
	policy := r.opts.Policies[d.Client]
	decided := convscope.Policies{Client: policy}.Decide(ctx, a.facts(d), d.Request)
	switch {
	case decided.Deny:
		e.Answer, e.AnswerBy, e.Error = Refuse, "client", decided.Error
	case decided.Allow:
		e.Answer, e.AnswerBy = Allow, "client"
	case r.opts.Agent == nil || policy != "" && !decided.Auto:
		e.Answer = Ask
	default:
		a.askPermissionAgent(ctx, d, conversation, &e)
	}
	// What was really done counts for the policies too.
	if d.Allowed && risky && len(a.used) < maxUsed {
		use := convscope.Use{Op: op, Turn: len(a.turns)}
		if len(args) > 0 {
			use.Repo = args[0]
		}
		if len(args) > 1 {
			use.Ref = args[1]
		}
		a.used = append(a.used, use)
	}
	return e
}

func (a *agent) facts(d Decision) convscope.Facts {
	return convscope.Facts{Agent: d.Agent, Used: a.used}
}

var errCalls = errors.New("the limit for calls of the model is reached")

func (a *agent) askPermissionAgent(ctx context.Context, d Decision, conversation string, e *Entry) {
	r := a.recorder
	e.Answer, e.AnswerBy = Unknown, "permission agent"
	program, id, _ := strings.Cut(conversation, ":")
	read := r.opts.Readers[program]
	if read == nil {
		e.Error = "the conversation of this agent is not known"
		return
	}
	turns, err := read(ctx, id)
	if err != nil {
		e.Error = err.Error()
		return
	}
	a.turns = before(turns, d.At)
	if a.session == nil || a.conversation != conversation {
		a.conversation, a.used = conversation, nil
		a.session = &convscope.Session{
			Parent:       convscope.Person{Policy: convscope.Everything},
			Conversation: a,
			Agent:        a,
			Configured:   r.opts.Configured,
			Idle:         convscope.DefaultIdle,
			Now:          func() time.Time { return a.at },
			Log:          func(run convscope.Run) { a.run = &run },
			LogDropped:   func(rules []string) { a.left = append(a.left, rules...) },
		}
	}
	a.session.Facts = func() convscope.Facts { return a.facts(d) }
	a.run, a.left, a.failure, a.called, a.at = nil, nil, nil, 0, d.At
	allowed := a.session.Authorize(ctx, d.Request)
	e.Goal, e.Policy, e.LeftOut, e.ModelCalls = a.session.Goal, a.session.Policy, a.left, a.called
	switch {
	case allowed:
		e.Answer = Allow
	case a.failure != nil:
		e.Error = a.failure.Error()
	case a.run != nil && a.run.Deny:
		e.Answer = Refuse
	default:
		e.Answer = Ask
		if a.run != nil {
			e.Error = a.run.Error
		}
	}
}

// before leaves out what the parent had not written yet when Baxter decided, and all after it.
func before(turns []convscope.Turn, at time.Time) []convscope.Turn {
	i := slices.IndexFunc(turns, func(t convscope.Turn) bool { return t.Author == convscope.Parent && t.At.After(at) })
	if i >= 0 {
		turns = turns[:i]
	}
	return turns
}

// Turns and Subagents make the agent the conversation of its session: it was read already.
func (a *agent) Turns(context.Context) ([]convscope.Turn, error) { return a.turns, nil }

func (a *agent) Subagents(context.Context) ([]convscope.Conversation, error) { return nil, nil }

// Judge asks the model, within the limit for all agents together.
func (a *agent) Judge(ctx context.Context, explore convscope.Explorer, goal, policy string, req requestinfo.RequestInfo) (convscope.Verdict, error) {
	if !a.recorder.mayCall(time.Now()) {
		a.failure = errCalls
		return convscope.Verdict{}, errCalls
	}
	a.called++
	verdict, err := a.recorder.opts.Agent.Judge(ctx, explore, goal, policy, req)
	if err != nil {
		a.failure = err
	}
	return verdict, err
}

func (r *Recorder) mayCall(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = slices.DeleteFunc(r.calls, func(at time.Time) bool { return now.Sub(at) >= time.Hour })
	if len(r.calls) >= r.opts.MaxCallsPerHour {
		return false
	}
	r.calls = append(r.calls, now)
	return true
}
