package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/secret"
)

var start = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func push(branch string) requestinfo.RequestInfo {
	return requestinfo.RequestInfo{Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Branch: branch}
}

type judge func(convscope.Explorer, requestinfo.RequestInfo) (convscope.Verdict, error)

func (j judge) Judge(_ context.Context, e convscope.Explorer, _, _ string, req requestinfo.RequestInfo) (convscope.Verdict, error) {
	return j(e, req)
}

func newRecorder(t *testing.T, opts Options) *Recorder {
	t.Helper()
	opts.Dir = filepath.Join(t.TempDir(), "shadow")
	if opts.MaxCallsPerHour == 0 {
		opts.MaxCallsPerHour = 100
	}
	r, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func entries(t *testing.T, r *Recorder) []Entry {
	t.Helper()
	all, damaged, err := readLog(r.opts.Dir)
	if err != nil || damaged != 0 {
		t.Fatalf("%d damaged, %v", damaged, err)
	}
	return all
}

func TestTheClientPolicyIsTried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRecorder(t, Options{Policies: map[string]string{
			"t3": `allow() :- request("git.push", "acme/widgets", "dev"). deny() :- request("git.push", _, "main").`,
		}})
		defer r.Close()
		at := start
		for _, d := range []Decision{
			{Request: push("dev"), Allowed: true},
			{Request: push("main"), Allowed: true},
			{Request: push("other"), Allowed: true},
			{Request: push("other")},
			{Request: push("dev"), Client: "another"},
			{Request: requestinfo.RequestInfo{Permission: "new:thing"}, Allowed: true},
		} {
			at = at.Add(time.Minute)
			d.At, d.AgentID, d.Agent = at, "id", "ivy"
			if d.Client == "" {
				d.Client = "t3"
			}
			r.Observe(d)
			r.Observe(d) // at once again, which is not a new decision
		}
		synctest.Wait()
		var got []string
		for _, e := range entries(t, r) {
			got = append(got, e.Answer)
		}
		if want := "allow refuse ask ask ask refuse"; strings.Join(got, " ") != want {
			t.Errorf("got %v, want %s", got, want)
		}
	})
}

func TestThePermissionAgentSeesTheConversation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const allowDev = "# @goal: Push the fix\n# @quote user: Push the fix to dev\nallow() :- request(\"git.push\", \"acme/widgets\", \"dev\")."
		turns := []convscope.Turn{
			{Author: convscope.Parent, Text: "Push the fix to dev", At: start},
			{Author: convscope.Parent, Text: "Now main, too", At: start.Add(time.Hour)},
		}
		var broken error
		calls := 0
		r := newRecorder(t, Options{
			Readers: map[string]Reader{"t3code": func(_ context.Context, id string) ([]convscope.Turn, error) {
				if id != "thread-1" {
					t.Errorf("read %q", id)
				}
				return turns, broken
			}},
			Agent: judge(func(e convscope.Explorer, _ requestinfo.RequestInfo) (convscope.Verdict, error) {
				calls++
				if len(e.Turns) != 1 {
					t.Errorf("the model sees %d messages, but one came later", len(e.Turns))
				}
				return convscope.Verdict{Goal: "Push the fix", Policy: allowDev}, nil
			}),
		})
		defer r.Close()
		observe := func(minute int, branch string, allowed bool) Entry {
			t.Helper()
			r.Observe(Decision{At: start.Add(time.Duration(minute) * time.Minute), AgentID: "id", Agent: "ivy", Client: "t3", Request: push(branch), Allowed: allowed, By: "a person"})
			synctest.Wait()
			all := entries(t, r)
			return all[len(all)-1]
		}
		if e := observe(1, "dev", true); e.Answer != Unknown || !strings.Contains(e.Error, "not known") {
			t.Errorf("without a conversation: %+v", e)
		}
		r.Converses("id", "../../etc:x")
		r.Converses("id", "t3code:thread-1")
		if e := observe(2, "dev", true); e.Answer != Allow || e.ModelCalls != 1 || e.Goal != "Push the fix" || e.Policy == "" {
			t.Errorf("dev: %+v", e)
		}
		if e := observe(3, "dev", true); e.Answer != Allow || e.ModelCalls != 0 {
			t.Errorf("the policy was not used again: %+v", e)
		}
		if e := observe(4, "main", true); e.Answer != Ask || e.Allowed != true {
			t.Errorf("main: %+v", e)
		}
		if calls != 2 {
			t.Errorf("%d model calls, want 2", calls)
		}
		broken = errors.New("T3 Code cannot be reached")
		if e := observe(5, "dev", true); e.Answer != Unknown || e.Error != broken.Error() {
			t.Errorf("without T3 Code: %+v", e)
		}
	})
}

func TestLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		r := newRecorder(t, Options{MaxCallsPerHour: 1,
			Readers: map[string]Reader{"x": func(context.Context, string) ([]convscope.Turn, error) {
				<-block
				return []convscope.Turn{{Author: convscope.Parent, Text: "Do something", At: start}}, nil
			}},
			Agent: judge(func(convscope.Explorer, requestinfo.RequestInfo) (convscope.Verdict, error) {
				return convscope.Verdict{}, nil
			}),
		})
		defer r.Close()
		r.Converses("id", "x:1")
		for i := range maxWaiting + 11 { // one is being tried, and the last ten are too many
			r.Observe(Decision{At: start.Add(time.Duration(i) * time.Minute), AgentID: "id", Request: push("b" + strings.Repeat("x", i))})
			synctest.Wait()
		}
		close(block)
		synctest.Wait()
		all := entries(t, r)
		if len(all) != maxWaiting+1 || r.dropped.Load()+all[0].Dropped+all[1].Dropped != 10 {
			t.Errorf("%d tried, %d dropped", len(all), r.dropped.Load()+all[0].Dropped+all[1].Dropped)
		}
		if all[0].Answer != Ask || all[1].Answer != Unknown || all[1].Error != errCalls.Error() {
			t.Errorf("answers: %s, %s %q", all[0].Answer, all[1].Answer, all[1].Error)
		}
	})
	var off *Recorder
	off.Observe(Decision{})
	off.Converses("a", "t3code:b")
	off.Close()
}

func TestLogIsPrivateAndBounded(t *testing.T) {
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Dir: open}); err == nil {
		t.Error("a folder that others can read was used")
	}
	old := maxLog
	maxLog = 2000
	defer func() { maxLog = old }()
	l, err := openLog(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	for range 50 {
		if err := l.write(Entry{At: start, Answer: Allow, Goal: strings.Repeat("x", 100)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{logName, oldLogName} {
		info, err := os.Stat(filepath.Join(l.dir, name))
		if err != nil || info.Mode().Perm() != 0o600 || info.Size() > maxLog {
			t.Errorf("%s: %v %v", name, info, err)
		}
	}
	var out strings.Builder
	if err := Report(l.dir, &out); err != nil || !strings.Contains(out.String(), "The policies would allow what Baxter did not") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func TestReportGroupsDecisions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	l, err := openLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Entry{
		{Allowed: true, Answer: Allow}, {Answer: Ask}, {Answer: Refuse},
		{Answer: Allow, Operation: []string{"git.push", "acme/widgets", "\x1b[31mmain"}, Goal: "Push"},
		{Allowed: true, Answer: Refuse}, {Allowed: true, Answer: Ask}, {Allowed: true, Answer: Ask}, {Answer: Unknown, ModelCalls: 1},
	} {
		e.At = start
		if err := l.write(e); err != nil {
			t.Fatal(err)
		}
	}
	l.close()
	var out strings.Builder
	if err := Report(dir, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"8 decisions", "3  Same as Baxter", "1  The policies would allow what Baxter did not", "1  The policies would refuse what Baxter allowed",
		"2  The policies would ask", "1  Could not be tried", `git.push acme/widgets \x1b[31mmain`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
}

func TestModel(t *testing.T) {
	status, reply := http.StatusOK, `{"status":"completed","output":[{"type":"reasoning"},{"type":"message","content":[{"type":"output_text","text":"# @goal: G\nallow()."}]}]}`
	var sent struct {
		Model string `json:"model"`
		Store *bool  `json:"store"`
		Input []message
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key" {
			t.Error("no key")
		}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()
	m := &Model{Endpoint: srv.URL, Name: "some-model", Effort: "low", Key: secret.New("key"), HTTP: srv.Client()}
	ask := func() (convscope.Verdict, error) {
		return m.Judge(t.Context(), convscope.Explorer{Key: "k", Turns: []convscope.Turn{{Author: convscope.Parent, Text: "Push it"}}}, "", "", push("dev"))
	}
	v, err := ask()
	if err != nil || v.Goal != "G" || !strings.Contains(v.Policy, "allow()") {
		t.Fatalf("%+v %v", v, err)
	}
	if sent.Model != "some-model" || sent.Store == nil || *sent.Store || len(sent.Input) != 2 || len(sent.Input[1].Content) != 3 {
		t.Errorf("sent %+v", sent)
	}
	for _, bad := range []struct {
		status int
		reply  string
	}{{500, reply}, {200, "{"}, {200, `{"status":"incomplete"}`}, {200, `{"status":"completed","output":[]}`}} {
		status, reply = bad.status, bad.reply
		if _, err := ask(); err == nil {
			t.Errorf("%d %s was accepted", bad.status, bad.reply)
		}
	}
}
