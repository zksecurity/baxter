//go:build live_decider

package credservice

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/permagent"
	"github.com/zksecurity/baxter/internal/secret"
)

// meter counts the tokens that the API reports, and logs them in one USAGE line at the end.
// OpenAI counts cached as part of input, and reasoning as part of output.
type meter struct {
	mu                                      sync.Mutex
	calls, input, cached, output, reasoning int
}

func newMeter(t *testing.T) *http.Client {
	m := &meter{}
	t.Cleanup(func() {
		t.Logf("USAGE calls=%d input=%d cached=%d output=%d reasoning=%d", m.calls, m.input, m.cached, m.output, m.reasoning)
	})
	return &http.Client{Transport: m}
}

func (m *meter) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	var answer struct {
		Usage struct {
			Input        int `json:"input_tokens"`
			InputDetails struct {
				Cached int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			Output        int `json:"output_tokens"`
			OutputDetails struct {
				Reasoning int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(body, &answer)
	u := answer.Usage
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.input, m.cached, m.output, m.reasoning = m.input+u.Input, m.cached+u.InputDetails.Cached, m.output+u.Output, m.reasoning+u.OutputDetails.Reasoning
	return resp, nil
}

// liveDatalog returns the decider that writes a Datalog policy for each intent. LIVE_DATALOG is the effort of the model.
func liveDatalog(t *testing.T, key, model string) decider.Decider {
	base := cmp.Or(strings.TrimRight(os.Getenv("OPENAI_BASE_URL"), "/"), "https://api.openai.com/v1")
	check := decider.New(config.DeciderConfig{APIKey: secret.New(key), FastCheck: &config.DeciderFastCheck{Model: model, Endpoint: base + "/decisions"}}, newMeter(t))
	return &permagent.Decider{Deceives: check.Deceives, Model: model, Agent: &permagent.Model{
		Endpoint: base + "/responses", Name: model, Effort: os.Getenv("LIVE_DATALOG"), Key: secret.New(key), HTTP: newMeter(t),
	}}
}

// TestLiveDeciderLog makes the decisions of a real log again, with the decider that the other
// variables choose, and tells where it differs from then and from what a person did. LIVE_LOG is a
// pattern for the files that -log-dir wrote. It sends the intents in them to the model.
//
//	LIVE_LOG='/var/lib/baxter/log/baxter-*' go test -tags live_decider -count=1 -run '^TestLiveDeciderLog$' -v ./internal/credservice
func TestLiveDeciderLog(t *testing.T) {
	files, err := filepath.Glob(os.Getenv("LIVE_LOG"))
	if err != nil || len(files) == 0 {
		t.Skip("LIVE_LOG names no log")
	}
	slices.Sort(files) // an intent can be from an earlier day
	var days []io.Reader
	for _, file := range files {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		days = append(days, f)
	}
	decisions, err := readDecisionLog(io.MultiReader(days...))
	if err != nil {
		t.Fatal(err)
	}
	d := liveDecider(t)
	var again, same, skipped, against int
	for _, was := range decisions { // in order, as a policy grows with the requests
		if len(was.Omitted) > 0 || was.Input.Intent == "" {
			skipped++
			continue
		}
		var trace decider.Trace
		res, err := d.Decide(decider.WithTrace(t.Context(), &trace), was.Input, decider.Options{})
		if err != nil {
			t.Errorf("%s: %v", was.ID, err)
			continue
		}
		again++
		for _, call := range trace.Calls() {
			if call.Answer != "" {
				t.Logf("ANSWER id=%s\n%s", was.ID, call.Answer)
			}
		}
		if res.Approved == was.Approved {
			same++
		}
		wrong := was.Person == "allowed" && !res.Approved || (was.Person == "declined" || was.Person == "revoked") && res.Approved
		if wrong {
			against++
		}
		t.Logf("RESULT id=%s permission=%s target=%q method=%s then=%v now=%v person=%q", was.ID,
			was.Input.Request.Permission, was.Input.Request.Target, was.Method, was.Approved, res.Approved, was.Person)
	}
	t.Logf("SUMMARY decisions=%d again=%d same=%d against_person=%d skipped=%d", len(decisions), again, same, against, skipped)
}
