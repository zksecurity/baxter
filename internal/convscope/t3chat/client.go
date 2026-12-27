package t3chat

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/secret"
)

const (
	maxPages    = 200
	maxResponse = 16 << 20
)

// Client reads threads from the MCP endpoint of a T3 Code server. Its token should only be
// able to read.
type Client struct {
	URL   string // of the endpoint, such as https://t3.example/mcp
	Token secret.String
	HTTP  *http.Client
}

var threadID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Turns reads the messages of a thread.
func (c *Client) Turns(ctx context.Context, thread string) ([]convscope.Turn, error) {
	if !threadID.MatchString(thread) {
		return nil, errors.New("this is not the ID of a thread")
	}
	session, err := c.start(ctx)
	if err != nil {
		return nil, err
	}
	var messages []Message
	after := -1
	for range maxPages {
		var page struct {
			Items        []Message `json:"items"`
			NextPosition *int      `json:"nextPosition"`
			HasMore      bool      `json:"hasMore"`
			Thread       struct {
				ParentThreadID *string `json:"parentThreadId"`
			} `json:"thread"`
		}
		args := map[string]any{"threadId": thread, "view": "messages", "limit": 100, "maxCharsPerItem": 20000, "runLimit": 1, "afterPosition": after}
		if err := c.tool(ctx, session, "t3_thread_read", args, &page); err != nil {
			return nil, err
		}
		if page.Thread.ParentThreadID != nil {
			return nil, errors.New("threads of subagents are not supported yet")
		}
		messages = append(messages, page.Items...)
		if !page.HasMore {
			return Turns(messages)
		}
		if page.NextPosition == nil || *page.NextPosition <= after {
			return nil, errors.New("T3 Code did not say where the thread goes on")
		}
		after = *page.NextPosition
	}
	return nil, errors.New("the thread is too long")
}

// start opens an MCP session and returns its ID, which a server need not have.
func (c *Client) start(ctx context.Context) (string, error) {
	params := map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "baxter", "version": "1"}}
	_, session, err := c.post(ctx, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}, true)
	if err != nil {
		return "", err
	}
	_, _, err = c.post(ctx, session, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}, false)
	return session, err
}

func (c *Client) tool(ctx context.Context, session, name string, args, out any) error {
	raw, _, err := c.post(ctx, session, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}}, true)
	if err != nil {
		return err
	}
	var result struct {
		IsError           bool            `json:"isError"`
		StructuredContent json.RawMessage `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &result); err != nil || result.IsError || len(result.StructuredContent) == 0 {
		return fmt.Errorf("T3 Code refused %s", name)
	}
	if err := json.Unmarshal(result.StructuredContent, out); err != nil {
		return fmt.Errorf("T3 Code gave an unexpected answer to %s", name)
	}
	return nil
}

// post sends one message and returns the result in the answer. Errors do not quote what the
// server wrote, as they go to the log of Baxter.
func (c *Client) post(ctx context.Context, session string, message any, answer bool) (json.RawMessage, string, error) {
	body, err := json.Marshal(message)
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, "", errors.New("the address of T3 Code is not valid")
	}
	req.Header.Set("Authorization", "Bearer "+c.Token.Reveal())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, "", errors.New("T3 Code cannot be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, "", fmt.Errorf("T3 Code answered with HTTP %d", resp.StatusCode)
	}
	if !answer {
		return nil, session, nil
	}
	data, err := readAnswer(resp)
	if err != nil {
		return nil, "", err
	}
	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		return nil, "", errors.New("T3 Code gave an answer that is no JSON")
	}
	if reply.Error != nil {
		return nil, "", fmt.Errorf("T3 Code answered with error %d", reply.Error.Code)
	}
	return reply.Result, resp.Header.Get("Mcp-Session-Id"), nil
}

// readAnswer returns the JSON of an answer, which can also come as the last event of a stream.
func readAnswer(resp *http.Response) ([]byte, error) {
	limited := io.LimitReader(resp.Body, maxResponse+1)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		data, err := io.ReadAll(limited)
		if err != nil || len(data) > maxResponse {
			return nil, errors.New("the answer of T3 Code is not whole")
		}
		return data, nil
	}
	lines := bufio.NewScanner(limited)
	lines.Buffer(nil, maxResponse)
	var data []byte
	for lines.Scan() {
		line := lines.Text()
		if text, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(append(data, strings.TrimPrefix(text, " ")...), '\n')
			continue
		}
		if line == "" && len(data) > 0 {
			var reply struct {
				ID *int `json:"id"`
			}
			if json.Unmarshal(data, &reply) == nil && reply.ID != nil {
				return data, nil
			}
			data = nil // a notification before it
		}
	}
	return nil, errors.New("the answer of T3 Code is not whole")
}
