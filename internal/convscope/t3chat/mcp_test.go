package t3chat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/t3mcp"
)

const (
	thread       = `{"threadId":"alpha","archived":false,"settled":false,"updatedAt":"2026-01-02T03:04:08Z"}`
	one          = `{"itemId":"u","position":0,"type":"user_message","createdBy":"user","creationSource":"web","text":"Keep 🔑","textTruncated":true,"nextTextOffset":7,"updatedAt":"2026-01-02T03:04:06Z"}`
	two          = `{"itemId":"u","position":0,"type":"user_message","createdBy":"user","creationSource":"web","text":" private.","updatedAt":"2026-01-02T03:04:06Z"}`
	three        = `{"itemId":"a","position":12,"type":"assistant_message","createdBy":"agent","creationSource":"provider","text":"Okay","updatedAt":"2026-01-02T03:04:05.975Z"}`
	first        = `{"thread":` + thread + `,"items":[` + one + `],"hasMore":true,"nextPosition":0}`
	continuation = `{"thread":{"threadId":"alpha"},"items":[` + two + `],"hasMore":false,"nextPosition":0}`
	final        = `{"thread":{"threadId":"alpha"},"items":[` + three + `],"hasMore":false,"nextPosition":12}`
	closing      = `{"thread":` + thread + `,"items":[` + three + `],"hasMore":false,"nextPosition":12}`
)

func TestT3MCP(t *testing.T) {
	var reads atomic.Int32
	endpoint := t3mcp.New(t, func(a t3mcp.Arguments) any {
		if a.ThreadID != "alpha" {
			t.Error("request changed thread")
		}
		switch reads.Add(1) {
		case 1:
			if a.After == nil || *a.After != -1 || a.Limit != 100 {
				t.Error("did not start at the beginning")
			}
			return json.RawMessage(first)
		case 2:
			if a.ItemID != "u" || a.Offset == nil || *a.Offset != 7 || a.After != nil {
				t.Error("wrong text continuation")
			}
			return json.RawMessage(continuation)
		case 3:
			if a.After == nil || *a.After != 0 || a.Limit != 100 {
				t.Error("lost the zero cursor")
			}
			return json.RawMessage(final)
		case 4:
			if a.After != nil || a.Limit != 1 {
				t.Error("missing snapshot check")
			}
			return json.RawMessage(closing)
		}
		t.Error("unexpected read")
		return nil
	})
	s := MCPSource{Endpoint: endpoint, Token: secret.New(t3mcp.Token), ThreadID: "alpha"}
	turns, err := s.Turns(t.Context())
	if err != nil || len(turns) != 2 || turns[0].Author != convscope.Parent || turns[0].Text != "Keep 🔑 private." || turns[1].Author != convscope.Child || !turns[1].At.Equal(turns[0].At) {
		t.Fatalf("got %+v after %d reads, %v", turns, reads.Load(), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = s.Turns(ctx); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestRefuseIncompleteThread(t *testing.T) {
	for _, tc := range []struct {
		name     string
		page     int
		from, to string
	}{
		{"cross-thread", 0, "alpha", "beta"},
		{"closed", 0, `"settled":false`, `"settled":true`},
		{"archived", 0, `"archived":false`, `"archived":true`},
		{"moved", 0, `"settled":false`, `"movedTo":{}`},
		{"missing status", 0, `"hasMore":true,`, ""},
		{"missing time", 0, `"updatedAt":"2026-01-02T03:04:08Z"`, `"unused":1`},
		{"missing items", 0, "[" + one + "]", "null"},
		{"empty page", 0, one, ""},
		{"bad cursor", 0, `"nextPosition":0`, `"nextPosition":1`},
		{"missing offset", 0, `"nextTextOffset":7,`, ""},
		{"skipped characters", 0, `"nextTextOffset":7`, `"nextTextOffset":8`},
		{"wrong continuation", 1, `"itemId":"u"`, `"itemId":"a"`},
		{"wrong source", 1, `"web"`, `"mcp"`},
		{"mixed pages", 1, "alpha", "beta"},
		{"changed time", 1, "04:06", "04:07"},
		{"missing text", 1, `"text":" private.",`, ""},
		{"another item", 1, two, two + "," + three},
		{"more continued", 1, `"hasMore":false`, `"hasMore":true`},
		{"extra offset", 1, `"text":" private."`, `"text":" private.","nextTextOffset":8`},
		{"timestamp regression", 2, "04:05.975", "04:03"},
		{"non-increasing positions", 2, `"position":12`, `"position":0`},
		{"duplicate", 2, `"itemId":"a"`, `"itemId":"u"`},
		{"non-message", 2, "assistant_message", "tool"},
		{"missing origin", 2, `"creationSource":"provider",`, ""},
		{"wrong final cursor", 2, `"nextPosition":12`, `"nextPosition":9`},
		{"missing snapshot time", 3, `"updatedAt":"2026-01-02T03:04:08Z"`, `"unused":1`},
		{"changed tail text", 3, `"Okay"`, `"Changed"`},
		{"different tail", 3, `"itemId":"a"`, `"itemId":"last"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pages := []string{first, continuation, final, closing}
			pages[tc.page] = strings.Replace(pages[tc.page], tc.from, tc.to, 1)
			read := func(context.Context, map[string]any) (threadPage, error) {
				if len(pages) == 0 {
					t.Fatal("too many reads")
				}
				var p threadPage
				if err := json.Unmarshal([]byte(pages[0]), &p); err != nil {
					t.Fatal(err)
				}
				pages = pages[1:]
				return p, nil
			}
			if turns, err := readThread(t.Context(), "alpha", read, nil, nil); err == nil || turns != nil {
				t.Fatal("accepted a partial conversation")
			}
		})
	}
}

func TestThreadActivityDuringPagination(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
	}{
		{"only tool activity", "", ""},
		{"earlier message edited", " private.", " public."},
		{"earlier author changed", `"createdBy":"user"`, `"createdBy":"system"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A tool turn changed the timestamp during both reads. The
			// newest message is identical even in the two edited cases.
			newer := strings.Replace(closing, "04:08", "04:09", 1)
			pages := []string{first, continuation, final, newer, first, continuation, final, newer}
			for i := 4; i < 6; i++ {
				pages[i] = strings.Replace(pages[i], tc.from, tc.to, 1)
			}
			n := 0
			turns, err := readThread(t.Context(), "alpha", func(_ context.Context, args map[string]any) (threadPage, error) {
				if n >= len(pages) || n == 4 && args["afterPosition"] != -1 {
					t.Fatal("expected one complete verification read")
				}
				var p threadPage
				if err := json.Unmarshal([]byte(pages[n]), &p); err != nil {
					t.Fatal(err)
				}
				n++
				return p, nil
			}, nil, nil)
			if n != len(pages) || tc.from == "" && (err != nil || len(turns) != 2) ||
				tc.from != "" && (err == nil || turns != nil) {
				t.Fatalf("read %d pages, got %d turns, error %v", n, len(turns), err)
			}
		})
	}
}

func TestMCPProvenance(t *testing.T) {
	for _, tc := range []struct {
		name, source, extra string
		want                convscope.Author
	}{
		{"omitted", "web", `"visibility":"local"`, convscope.Parent},
		{"web", "web", `"sourceThreadId":"alpha","visibility":"local"`, convscope.Parent},
		{"mobile", "mobile", `"sourceThreadId":"alpha"`, convscope.Parent},
		{"relayed", "mcp", `"sourceThreadId":"alpha"`, convscope.Other},
		{"sender", "web", `"sourceThreadId":"alpha","senderThreadId":"x"`, convscope.Other},
		{"same sender", "web", `"sourceThreadId":"alpha","senderThreadId":"alpha"`, convscope.Other},
		{"other thread", "web", `"sourceThreadId":"x","visibility":"local"`, convscope.Other},
		{"subagent", "web", `"sourceThreadId":"alpha","subagentId":"s"`, convscope.Other},
		{"inherited", "web", `"sourceThreadId":"alpha","visibility":"inherited"`, convscope.Other},
		{"synthetic", "web", `"sourceThreadId":"alpha","visibility":"synthetic"`, convscope.Other},
		{"unrecognized visibility", "web", `"sourceThreadId":"alpha","visibility":"future"`, convscope.Other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := strings.Replace(two, `"web"`, `"`+tc.source+`"`, 1)
			endpoint := t3mcp.New(t, func(a t3mcp.Arguments) any {
				return json.RawMessage(`{"thread":` + thread + `,"hasMore":false,"items":[` + strings.TrimSuffix(item, "}") + "," + tc.extra + `}]}`)
			})
			turns, err := (MCPSource{Endpoint: endpoint, ThreadID: "alpha", Token: secret.New(t3mcp.Token)}).Turns(t.Context())
			if err != nil || len(turns) != 1 || turns[0].Author != tc.want {
				t.Fatalf("want %s, got %+v, %v", tc.want, turns, err)
			}
		})
	}
}

func TestMCPServerPins(t *testing.T) {
	var requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+t3mcp.Token {
			t.Error("missing MCP credential")
		}
		w.WriteHeader(http.StatusAccepted)
	})
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()
	pin := agentpki.SPKIDigest(srv.Certificate().RawSubjectPublicKeyInfo)
	other := agentpki.SPKIDigest([]byte("other key"))
	for _, tc := range []struct {
		name                string
		pins                []string
		untrusted, wrongDNS bool
		allow               bool
	}{
		{name: "default HTTPS", allow: true},
		{name: "leaf", pins: []string{pin}, allow: true},
		{name: "current", pins: []string{pin, other}, allow: true},
		{name: "replacement", pins: []string{other, pin}, allow: true},
		{name: "wrong pin", pins: []string{other}},
		{name: "untrusted chain", pins: []string{pin}, untrusted: true},
		{name: "wrong hostname", pins: []string{pin}, wrongDNS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := MCPSource{Endpoint: srv.URL + "/mcp", SPKIPins: tc.pins, Token: secret.New(t3mcp.Token)}
			tr, err := s.transport()
			if err != nil {
				t.Fatal(err)
			}
			defer tr.CloseIdleConnections()
			if tr.TLSClientConfig == nil {
				tr.TLSClientConfig = &tls.Config{}
			}
			tr.TLSClientConfig.RootCAs = x509.NewCertPool()
			if !tc.untrusted {
				tr.TLSClientConfig.RootCAs.AddCert(srv.Certificate())
			}
			if tc.wrongDNS {
				tr.TLSClientConfig.ServerName = "wrong.invalid"
			}
			c := mcpReader{source: s, http: &http.Client{Transport: tr}}
			before := requests.Load()
			resp, err := c.request(t.Context(), http.MethodPost, nil)
			if resp != nil {
				resp.Body.Close()
			}
			if tc.allow {
				if err != nil || requests.Load() != before+1 {
					t.Fatalf("expected one successful request, got %v", err)
				}
			} else if err != errUnavailable || requests.Load() != before {
				t.Fatalf("failed TLS checks must stop the bearer before HTTP, got %v", err)
			}
		})
	}

	local := httptest.NewServer(handler)
	defer local.Close()
	before := requests.Load()
	s := MCPSource{Endpoint: local.URL + "/mcp", SPKIPins: []string{pin}, Token: secret.New(t3mcp.Token), ThreadID: "alpha"}
	if _, err := s.Turns(t.Context()); err != errUnavailable || requests.Load() != before {
		t.Fatal("sent a pinned MCP request over plain HTTP")
	}
}

func TestMCPTransportErrors(t *testing.T) {
	for _, u := range []string{"http://public.example/mcp", "https://name:password@foo/mcp", "https://foo/mcp?token=other", "https://foo/mcp#fragment", "http://127.0.0.1:123/else", "https://:443/mcp"} {
		if ValidEndpoint(u) {
			t.Error("unsafe endpoint", u)
		}
	}
	for _, u := range []string{"https://t3.example/mcp", "http://localhost:3000/mcp", "http://[::1]:4000/mcp"} {
		if !ValidEndpoint(u) {
			t.Error("bad endpoint", u)
		}
	}
	for _, reply := range []string{"redirect", "broken", `{"jsonrpc":"2.0","id":2,"result":{"isError":true,"structuredContent":` + closing + `}}`, `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"fake"}]}}`, `{"jsonrpc":"2.0","id":2,"error":{"message":"private upstream error"}}`, `{"jsonrpc":"2.0","id":2,"id":2,"result":{}}`, `{"jsonrpc":"2.0","id":99,"result":{"structuredContent":` + closing + `}}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mcp" {
				t.Error("followed a redirect")
				return
			}
			var rpc struct{ Method string }
			json.NewDecoder(r.Body).Decode(&rpc)
			w.Header().Set("Content-Type", "application/json")
			switch rpc.Method {
			case "initialize":
				io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
			case "notifications/initialized":
				w.WriteHeader(202)
			default:
				if reply == "redirect" {
					http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
					return
				}
				io.WriteString(w, reply)
			}
		}))
		turns, err := (MCPSource{Endpoint: srv.URL + "/mcp", ThreadID: "alpha", Token: secret.New(t3mcp.Token)}).Turns(t.Context())
		srv.Close()
		if err == nil || turns != nil || strings.Contains(fmt.Sprint(err), "private") || strings.Contains(fmt.Sprint(err), t3mcp.Token) {
			t.Error("unsafe transport response", err)
		}
	}
}

func TestPrivateMCPSession(t *testing.T) {
	var requests, initializations, closes atomic.Int32
	var expire, outage atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+t3mcp.Token {
			t.Error("wrong credentials")
		}
		sessionID := r.Header.Get("Mcp-Session-Id")
		if r.Method == http.MethodDelete {
			closes.Add(1)
			w.WriteHeader(204)
			return
		}
		var call struct {
			Method string
			ID     int
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch call.Method {
		case "initialize":
			if sessionID != "" {
				t.Error("attempted to reinitialize a stale session")
			}
			w.Header().Set("Mcp-Session-Id", fmt.Sprint("session-", initializations.Add(1)))
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18"}}`, call.ID)
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/call":
			if sessionID != fmt.Sprint("session-", initializations.Load()) {
				t.Error("stale MCP session")
			}
			if expire.Swap(false) {
				w.WriteHeader(404)
				return
			}
			if outage.Load() {
				w.WriteHeader(503)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"structuredContent":%s}}`, call.ID, closing)
		default:
			t.Error("unexpected method")
		}
	}))
	defer srv.Close()
	session := new(MCPSession)
	defer session.Close()
	source := MCPSource{Endpoint: srv.URL + "/mcp", ThreadID: "alpha", Token: secret.New(t3mcp.Token), Session: session, Cursor: &Cursor{}}
	check := func(s MCPSource, count int32, allowed bool) {
		t.Helper()
		before := requests.Load()
		turns, err := s.Turns(t.Context())
		if (err == nil) != allowed || (len(turns) > 0) != allowed || requests.Load()-before != count {
			t.Fatalf("got %d requests, %d turns, error %v", requests.Load()-before, len(turns), err)
		}
	}
	check(source, 3, true)
	check(source, 1, true)
	for _, changed := range []func(*MCPSource){
		func(s *MCPSource) { s.ThreadID = "other" },
		func(s *MCPSource) { s.Endpoint += "/different" },
		func(s *MCPSource) { s.Token = secret.New("different") },
		func(s *MCPSource) { s.SPKIPins = []string{} },
	} {
		other := source
		changed(&other)
		check(other, 0, false)
	}
	outage.Store(true)
	check(source, 1, false)
	outage.Store(false)
	expire.Store(true)
	check(source, 4, true) // expired session, initialize, notify, new read
	check(source, 1, true)
	session.Close()
	check(source, 0, false)
	if initializations.Load() != 2 || closes.Load() != 1 {
		t.Fatal("unexpected session lifetime")
	}
}
func TestMCPDeadlineAtStartup(t *testing.T) {
	// Exercise the real transport without waiting for a network timeout.
	src := MCPSource{Endpoint: "http://127.0.0.1:8080/mcp", ThreadID: "alpha", Token: secret.New("fixture")}
	ctx, cancel := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer cancel()
	if _, err := src.connect(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("connection deadline lost: %v", err)
	}
	if _, err := src.Turns(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("conversation deadline lost: %v", err)
	}
}
