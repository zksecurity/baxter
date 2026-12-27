// Package permagent decides requests under an approved intent with a Datalog policy, which a
// model writes from the text of the intent. A policy only decides within the rules of the
// operator for automatic decisions: Baxter checks these first.
package permagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/secret"
)

// Model is a permission agent that asks a model through the OpenAI Responses API.
type Model struct {
	Endpoint, Name, Effort string
	Key                    secret.String
	HTTP                   *http.Client
}

const (
	modelTimeout     = 2 * time.Minute
	maxModelResponse = 4 << 20
)

type part struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type message struct {
	Role    string `json:"role"`
	Content []part `json:"content"`
}

func (m *Model) Judge(ctx context.Context, explore convscope.Explorer, goal, policy string, req requestinfo.RequestInfo) (_ convscope.Verdict, err error) {
	prompt, err := explore.Prompt(goal, policy, req)
	if err != nil {
		return convscope.Verdict{}, err
	}
	// The parts that change least come first, for the cache of the provider.
	texts := func(all ...string) (parts []part) {
		for _, text := range all {
			parts = append(parts, part{"input_text", text})
		}
		return parts
	}
	body, err := json.Marshal(map[string]any{
		"model":     m.Name,
		"store":     false, // the provider should not keep the conversation
		"reasoning": map[string]string{"effort": m.Effort},
		"input": []message{
			{"developer", texts(prompt.Shared)},
			{"user", texts(append(append([]string{prompt.Agent}, prompt.Conversation...), prompt.Now)...)},
		},
	})
	if err != nil {
		return convscope.Verdict{}, err
	}
	version := sha256.Sum256([]byte(prompt.Shared))
	record := decider.Call{Model: m.Name, Effort: m.Effort, Prompt: hex.EncodeToString(version[:6])}
	var data []byte
	defer func(ctx context.Context, start time.Time) { decider.Record(ctx, start, record, data, err) }(ctx, time.Now())
	ctx, cancel := context.WithTimeout(ctx, modelTimeout)
	defer cancel()
	call, err := http.NewRequestWithContext(ctx, http.MethodPost, m.Endpoint, bytes.NewReader(body))
	if err != nil {
		return convscope.Verdict{}, errors.New("the address of the model is not valid")
	}
	call.Header.Set("Authorization", "Bearer "+m.Key.Reveal())
	call.Header.Set("Content-Type", "application/json")
	resp, err := m.HTTP.Do(call)
	if err != nil {
		return convscope.Verdict{}, errors.New("the model cannot be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return convscope.Verdict{}, fmt.Errorf("the model answered with HTTP %d", resp.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxModelResponse+1))
	if err != nil || len(data) > maxModelResponse {
		return convscope.Verdict{}, errors.New("the answer of the model is not whole")
	}
	var answer struct {
		Status string `json:"status"`
		Output []struct {
			Type    string `json:"type"`
			Content []part `json:"content"`
		} `json:"output"`
	}
	if err := json.Unmarshal(data, &answer); err != nil || answer.Status != "completed" {
		return convscope.Verdict{}, errors.New("the model gave no whole answer")
	}
	var text strings.Builder
	for _, item := range answer.Output {
		for _, p := range item.Content {
			if item.Type == "message" && p.Type == "output_text" {
				text.WriteString(p.Text)
			}
		}
	}
	if strings.TrimSpace(text.String()) == "" {
		return convscope.Verdict{}, errors.New("the model gave no answer")
	}
	record.Answer = text.String()
	return convscope.ParseVerdict(record.Answer), nil
}
