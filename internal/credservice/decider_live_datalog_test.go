//go:build live_decider

package credservice

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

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
	return &permagent.Decider{Model: model, Agent: &permagent.Model{
		Endpoint: base + "/responses", Name: model, Effort: os.Getenv("LIVE_DATALOG"), Key: secret.New(key), HTTP: newMeter(t),
	}}
}
