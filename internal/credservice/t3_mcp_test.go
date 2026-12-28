package credservice

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/testfixture/t3mcp"
)

func TestBoundT3Policy(t *testing.T) {
	var crossed, offline, partial, forwarded, agentOnly atomic.Bool
	var modelCalls, reads atomic.Int64
	at := time.Now().UTC().Add(-1 * time.Minute)
	endpoint := t3mcp.New(t, func(a t3mcp.Arguments) any {
		reads.Add(1)
		if offline.Load() {
			return nil
		}
		id := a.ThreadID
		if crossed.Load() {
			id = "beta"
		}
		var msg string
		switch id {
		case "alpha":
			msg = firstMessage
		case "beta":
			msg = followUp
		default:
			t.Error("unrecognized thread")
			return nil
		}
		source := "web"
		if forwarded.Load() {
			source = "mcp"
		}
		item := map[string]any{"itemId": "u", "position": 3, "type": "user_message", "createdBy": "user", "creationSource": source, "text": msg, "updatedAt": at}
		if agentOnly.Load() {
			item["createdBy"] = "agent"
			item["creationSource"] = "provider"
			item["type"] = "assistant_message"
		}
		return map[string]any{"thread": map[string]any{"threadId": id, "updatedAt": at}, "items": []any{item}, "hasMore": partial.Load()}
	})
	chat := &config.T3Config{Endpoint: endpoint, Client: enrolled.Client, Token: secret.New(t3mcp.Token)}
	judge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelCalls.Add(1)
		var body struct {
			Input []struct{ Content []struct{ Text string } }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Input) != 2 {
			t.Error("bad policy request")
			return
		}
		var texts []string
		for _, c := range body.Input[1].Content {
			texts = append(texts, c.Text)
		}
		text := strings.Join(texts, "\n")
		a, b := strings.Contains(text, firstMessage), strings.Contains(text, followUp)
		if a == b || strings.Contains(text, t3mcp.Token) {
			t.Error("mixed or missing user instructions")
			return
		}
		policy := firstPolicy
		if b {
			policy = nextPolicy
		}
		io.WriteString(w, policyResponse("", policy))
	}))
	defer judge.Close()
	cfg := intentTestConfig(t, judge.URL+"/v1/responses")
	cfg.PolicyAgent.T3 = chat
	cfg.PolicyAgent.Intents = false
	testPolicy(cfg, `auto() :- request("git.push", "github.com/acme/widgets"). deny() :- request("git.push", "github.com/acme/widgets", "main").`)
	cfg = enrolled.Config(t, cfg, time.Now())
	m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(judge.Client()))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	register := func(thread string) Identity {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body enrollproto.EnrollRequest
			if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
				t.Fatal(e)
			}
			body.ExternalID = thread
			data, _ := json.Marshal(body)
			r.Body = io.NopCloser(bytes.NewReader(data))
			r.ContentLength = int64(len(data))
			m.AgentHandler().ServeHTTP(w, r)
		})
		req, _ := enrolled.Request(t, h, enrolled.Origin, enrolled.Token)
		req.Header.Set("X-Thread-Id", "ignored")
		return admitTestPeer(t, m, req)
	}
	a, b := register("alpha"), register("beta")
	if a.ID() == b.ID() || a.principal().ExternalID() != "alpha" || b.principal().ExternalID() != "beta" {
		t.Fatal("shared principal")
	}
	const write = "github:contents:write"
	const dev = "acme/widgets@dev"
	const stage = "acme/widgets@staging"
	alpha, beta := tryAccess{t, m, a}, tryAccess{t, m, b}
	alpha.want(false, write, "acme/widgets@main")
	if reads.Load() != 0 {
		t.Fatal("contacted T3 on explicit deny")
	}
	agentOnly.Store(true)
	alpha.want(false, write, dev)
	if modelCalls.Load() != 0 {
		t.Fatal("agent-only chat reached the model")
	}
	agentOnly.Store(false)
	alpha.want(true, write, dev)
	beta.want(true, write, stage)
	if modelCalls.Load() != 2 {
		t.Fatal("unexpected policy calls")
	}
	alpha.want(false, write, stage)
	beta.want(false, write, dev)
	before := modelCalls.Load()
	for _, tc := range []struct {
		name string
		flag *atomic.Bool
	}{
		{"different thread", &crossed}, {"forwarded user", &forwarded}, {"agent only", &agentOnly}, {"partial thread", &partial}, {"offline", &offline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.flag.Store(true)
			alpha.want(false, write, dev)
			if historyFor(t, m, a).Current != 0 {
				t.Fatal("old policy remained active")
			}
			tc.flag.Store(false)
			alpha.want(true, write, dev)
		})
	}
	if modelCalls.Load() != before {
		t.Fatal("called model on an unverified conversation")
	}
}
