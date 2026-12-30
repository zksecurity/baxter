package mcpstdio

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/mcpproxy/mcpwire"
)

type fake struct {
	asked chan string
	block chan struct{} // a call of "slow" waits for it
}

func (f *fake) List(context.Context) ([]mcpwire.Tool, error) {
	f.asked <- "list"
	return []mcpwire.Tool{{Name: "a", InputSchema: jsontext.Value("{\n \"type\": \"object\"\n}")}}, nil
}

func (f *fake) Call(ctx context.Context, tool string, arguments jsontext.Value) (*mcpwire.Result, error) {
	f.asked <- tool + " " + string(arguments)
	switch tool {
	case "denied":
		return nil, errors.New("access denied")
	case "slow":
		select {
		case <-f.block:
		case <-ctx.Done():
			f.asked <- "stopped"
			return nil, ctx.Err()
		}
	}
	return &mcpwire.Result{Content: []jsontext.Value{jsontext.Value("{\"type\":\"text\",\n\"text\":\"ok\"}")}, StructuredContent: jsontext.Value(`{"n":1}`)}, nil
}

type client struct {
	t    *testing.T
	in   *io.PipeWriter
	out  *bufio.Reader
	back *fake
	done chan error
}

func start(t *testing.T) *client {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &client{t: t, in: inW, out: bufio.NewReader(outR), back: &fake{asked: make(chan string, 100), block: make(chan struct{})}, done: make(chan error, 1)}
	s := &Server{Backend: c.back, Name: "tracker", Version: "v1"}
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		c.done <- s.Serve(ctx, inR, outW)
		outW.Close()
	}()
	t.Cleanup(func() { cancel(); inW.Close(); outR.Close() })
	return c
}

func (c *client) send(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) read() string {
	c.t.Helper()
	line, err := c.out.ReadString('\n')
	if err != nil || !json.Valid([]byte(line)) {
		c.t.Fatalf("%q %v", line, err)
	}
	return strings.TrimSpace(line)
}

func (c *client) expect(line string, want ...string) string {
	c.t.Helper()
	c.send(line)
	got := c.read()
	for _, w := range want {
		if !strings.Contains(got, w) {
			c.t.Errorf("%s\ngot  %s\nwant %s", line, got, w)
		}
	}
	return got
}

func (c *client) quiet() {
	c.t.Helper()
	select {
	case asked := <-c.back.asked:
		c.t.Errorf("the backend was asked for %s", asked)
	default:
	}
}

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`

// What Claude Code 2.1 sends.
func TestHandshakeClient(t *testing.T) {
	c := start(t)
	c.expect(`{"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"roots":{},"elicitation":{}},"clientInfo":{"name":"claude-code","version":"2.1.358"}},"jsonrpc":"2.0","id":0}`,
		`"id":0`, `"protocolVersion":"2025-11-25"`, `"capabilities":{"tools":{}}`, `"serverInfo":{"name":"baxter-tracker","version":"v1"}`)
	c.send(`{"method":"notifications/initialized","jsonrpc":"2.0"}`)
	c.quiet()
	got := c.expect(`{"method":"tools/list","jsonrpc":"2.0","id":1}`, `"id":1`, `"name":"a"`, `"inputSchema":{"type":"object"}`)
	if strings.Contains(got, "resultType") || strings.Contains(got, "_meta") {
		t.Errorf("fields of another version: %s", got)
	}
	<-c.back.asked
	c.expect(`{"method":"tools/call","params":{"name":"a","arguments":{"x":1},"_meta":{"progressToken":2,"claudecode/toolUseId":"secret-value"}},"jsonrpc":"2.0","id":2}`,
		`"id":2`, `"text":"ok"`, `"structuredContent":{"n":1}`, `"isError":false`)
	if asked := <-c.back.asked; asked != `a {"x":1}` {
		t.Errorf("the backend got %s", asked)
	}
	c.expect(`{"jsonrpc":"2.0","id":"p","method":"ping"}`, `"id":"p"`, `"result":{}`)
	c.expect(`{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, "already initialized")
}

// What Codex 0.180 sends to a server with and without 2026-07-28.
func TestModernClient(t *testing.T) {
	c := start(t)
	c.expect(`{"jsonrpc":"2.0","id":0,"method":"server/discover","params":{`+modernMeta+`}}`,
		`"supportedVersions":["2026-07-28","2025-11-25","2025-06-18"]`, `"resultType":"complete"`, `"cacheScope":"private"`, `"io.modelcontextprotocol/serverInfo"`)
	c.quiet()
	meta := strings.TrimSuffix(modernMeta, "}") + `,"progressToken":1,"threadId":"private-thread"}`
	c.expect(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+meta+`}}`, `"resultType":"complete"`, `"ttlMs":0`, `"name":"a"`)
	<-c.back.asked
	got := c.expect(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a",`+meta+`}}`, `"resultType":"complete"`, `"text":"ok"`)
	if asked := <-c.back.asked; asked != "a " || strings.Contains(got, "private-thread") {
		t.Errorf("the backend got %q, the client %s", asked, got)
	}
	// Metadata cannot select what bx does not support.
	c.expect(strings.ReplaceAll(`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{`+modernMeta+`}}`, "2026-07-28", "2027-01-01"),
		`"code":-32022`, `"requested":"2027-01-01"`, `"supported":["2026-07-28"`)
	c.expect(`{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, `"code":-32602`, "clientCapabilities")
	c.expect(`{"jsonrpc":"2.0","id":5,"method":"initialize","params":{`+modernMeta+`}}`, `"code":-32601`)
	c.quiet()
}

func TestFallbackClient(t *testing.T) {
	c := start(t)
	c.expect(`{"jsonrpc":"2.0","id":0,"method":"server/discover"}`, `"code":-32602`)
	c.expect(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"experimental":{}},"clientInfo":{"name":"codex","version":"0.180.0"}}}`, `"protocolVersion":"2025-06-18"`)
	c.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	c.expect(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"progressToken":0}}}`, `"name":"a"`)
	c.expect(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"_meta":{"threadId":"t","progressToken":1},"name":"a","arguments":{}}}`, `"text":"ok"`)
}

func TestOldVersionIsOffered(t *testing.T) {
	start(t).expect(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`, `"protocolVersion":"2025-11-25"`)
}

// Nothing here reaches Baxter.
func TestRefusedMessages(t *testing.T) {
	c := start(t)
	c.expect(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"}}`, "Send initialize first")
	c.expect(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, `"code":-32602`)
	c.expect(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, "result")
	for line, want := range map[string]string{
		`{`: `"code":-32700`,
		`[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`:                                            `"code":-32600`,
		`{"id":1,"method":"tools/list"}`:                                                              `"code":-32600`,
		`{"jsonrpc":"2.0","id":null,"method":"tools/list"}`:                                           `"code":-32600`,
		`{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}`:                                            `"code":-32600`,
		`{"jsonrpc":"2.0","id":{},"method":"tools/list"}`:                                             `"code":-32600`,
		`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}`:                                       `"code":-32700`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}`:                                  `"code":-32602`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":1}}`:                         `"code":-32602`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"x"}}`:                      `"code":-32602`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`:                                              `"code":-32602`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}`:                          `"code":-32602`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":[]}}`:         `"code":-32602`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":null}}`:       `"code":-32602`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","task":{}}}`:              `\"task\"`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","requestState":""}}`:      `\"requestState\"`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","server":"other"}}`:       `\"server\"`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`:                                          `"code":-32601`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///"}}`:              `"code":-32601`,
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get"}`:                                             `"code":-32601`,
		`{"jsonrpc":"2.0","id":1,"method":"completion/complete"}`:                                     `"code":-32601`,
		`{"jsonrpc":"2.0","id":1,"method":"logging/setLevel"}`:                                        `"code":-32601`,
		`{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen"}`:                                    `"code":-32601`,
		`{"jsonrpc":"2.0","id":1,"method":"tasks/get"}`:                                               `"code":-32601`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":"` + strings.Repeat("x", maxLine) + `"}}`: "too large",
	} {
		c.expect(line, want)
	}
	// Answers and notifications have no answer. The next one shows that nothing came between.
	c.send(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	c.send(`{"jsonrpc":"2.0","method":"notifications/unknown"}`)
	c.send("")
	c.expect(`{"jsonrpc":"2.0","id":9,"method":"ping"}`, `"id":9`)
	c.quiet()
}

func TestDenialIsForTheModel(t *testing.T) {
	c := start(t)
	c.expect(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"denied",`+modernMeta+`}}`, `"isError":true`, `"text":"access denied"`)
}

func TestConcurrentCallsAndCancel(t *testing.T) {
	c := start(t)
	slow := func(id string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"slow",` + modernMeta + `}}`
	}
	c.send(slow("1"))
	<-c.back.asked
	c.expect(slow("1"), "still running")
	// A string is another ID than the number.
	c.send(slow(`"1"`))
	<-c.back.asked
	c.expect(`{"jsonrpc":"2.0","id":2,"method":"ping"}`, `"id":2`)
	c.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	select {
	case asked := <-c.back.asked:
		if asked != "stopped" {
			t.Fatal(asked)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not cancelled")
	}
	close(c.back.block)
	if got := c.read(); !strings.Contains(got, `"id":"1"`) {
		t.Errorf("got %s, want only the answer to the other call", got)
	}
}

func TestTooManyCalls(t *testing.T) {
	c := start(t)
	for i := range maxInFlight {
		c.send(`{"jsonrpc":"2.0","id":"` + string(rune('a'+i)) + `","method":"tools/call","params":{"name":"slow",` + modernMeta + `}}`)
		<-c.back.asked
	}
	c.expect(`{"jsonrpc":"2.0","id":"z","method":"tools/list","params":{`+modernMeta+`}}`, "Too many requests")
}

func TestEndOfInput(t *testing.T) {
	c := start(t)
	c.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow",` + modernMeta + `}}`)
	<-c.back.asked
	c.in.Close()
	close(c.back.block)
	if got := c.read(); !strings.Contains(got, `"text":"ok"`) {
		t.Errorf("the call that was running gave %s", got)
	}
	select {
	case err := <-c.done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
}
