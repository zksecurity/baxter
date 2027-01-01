package gwclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/quic-go/quic-go/http3"

	"github.com/zksecurity/baxter/internal/testfixture/quictest"

	"golang.org/x/crypto/ssh"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
	"github.com/zksecurity/baxter/internal/namestore"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tlsutil"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func TestSanitizeDisplayAndMultilineAndCapabilities(t *testing.T) {
	// 1. Single-line SanitizeDisplayText: visibly escapes 7-bit & 8-bit control
	// characters, line breaks, tabs, Unicode Cf/BiDi overrides, and literal
	// backslashes so no raw control/format runes reach terminal output.
	rawSingle := "err " +
		"\x1b[31mRED\x1b[0m \u009b32mGREEN\u009b0m " +
		"\x1b]8;;https://evil.example\x07CLICK\x1b]8;;\x07 " +
		"\u009d0;EVIL_TITLE\u009c\u202eRTL\u2066LRI\r\nok\tline2\rcr\u2028sep"
	gotSingle := SanitizeDisplayText(rawSingle)
	for _, r := range gotSingle {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029' {
			t.Fatalf("SanitizeDisplayText emitted raw unsafe rune U+%04X in %q", r, gotSingle)
		}
	}
	for _, want := range []string{`\x1b[31mRED\x1b[0m`, `\u009b32mGREEN\u009b0m`, `\x07CLICK`, `\u009d0;EVIL_TITLE\u009c`, `\u202eRTL\u2066LRI`, `\r\nok\tline2\rcr\u2028sep`} {
		if !strings.Contains(gotSingle, want) {
			t.Fatalf("SanitizeDisplayText missing %q in %q", want, gotSingle)
		}
	}

	// 2. Multiline SanitizeMultilineDisplayText: preserves LF and TAB for
	// Markdown while visibly escaping CR (so CRLF renders distinctly from LF
	// and bare CR is escaped), U+2028/U+2029, C0/C1 controls, BiDi overrides,
	// and literal backslashes.
	rawDoc := "# Heading\r\n\t- item\n" +
		"unclosed \x1b]0;spoofed title\n" +
		"next \x1b[31mred\x1b[0m \u009b1mbold\u009b0m \u202ebidi\roverwrite\u2029end\n"
	gotDoc := SanitizeMultilineDisplayText(rawDoc)
	for _, r := range gotDoc {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\r' || r == '\u2028' || r == '\u2029' {
			t.Fatalf("SanitizeMultilineDisplayText emitted raw unsafe rune U+%04X in %q", r, gotDoc)
		}
	}
	for _, want := range []string{`# Heading\r` + "\n\t- item\n", `unclosed \x1b]0;spoofed title` + "\n", `next \x1b[31mred\x1b[0m \u009b1mbold\u009b0m \u202ebidi\roverwrite\u2029end` + "\n"} {
		if !strings.Contains(gotDoc, want) {
			t.Fatalf("SanitizeMultilineDisplayText missing %q in %q", want, gotDoc)
		}
	}

	// 3. SanitizeCapabilities escapes controls and BiDi overrides across all fields.
	scopeSlice := []string{"staging[env=dev]\u202e"}
	caps := CapabilitiesResponse{
		GatewayVersion: "v0.1.0",
		MinGWVersion:   "v0.1.1\x1b[31m",
		PrincipalID:    "sha256:abc\x1b[31m",
		Name:           "app\u202e",
		Client:         "dev\rclient",
		Permissions: []PermissionCapability{{
			Permission:     "token:use",
			Description:    "Forward\u009b31m",
			TargetFormat:   "NAME@https://HOST\r",
			TargetKind:     "required\r",
			TargetSyntax:   "<secret>@https://<host>\x1b[31m",
			TargetNote:     "note\u202e",
			TargetExamples: []string{"example.com\x07"},
		}},
		CommitIdentity: &CommitIdentityCapability{
			Name:  "Signer\u202e",
			Email: "signer@example.com\x07",
		},
		Secrets: []SecretCapability{{
			Name:         "api",
			Destinations: []string{"https://api.example.com"},
			Description:  "Forwarding secret\x1b[0m",
		}},
		LiveGrants: []RequestPairResult{{
			Permission: "hcloud:write",
			Target:     "staging",
			Scope:      &scopeSlice,
			GrantID:    "gr_123",
			Lifetime:   "1h",
		}},
	}
	cleanCaps := SanitizeCapabilities(caps)
	encoded, err := json.Marshal(cleanCaps)
	if err != nil {
		t.Fatalf("json.Marshal(cleanCaps): %v", err)
	}
	jsonStr := string(encoded)
	for _, r := range jsonStr {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("SanitizeCapabilities JSON emitted raw unsafe rune U+%04X:\n%s", r, jsonStr)
		}
	}
	for _, want := range []string{`\\x1b[31m`, `\\u202e`, `\\r`, `\\x07`, `\\u009b31m`} {
		if !strings.Contains(jsonStr, want) {
			t.Fatalf("SanitizeCapabilities JSON missing %q:\n%s", want, jsonStr)
		}
	}
}

func TestSanitizeMultilineDisplayTextDistinguishesCRLFAndBareCR(t *testing.T) {
	crlf := SanitizeMultilineDisplayText("line1\r\nline2\n")
	lf := SanitizeMultilineDisplayText("line1\nline2\n")
	lit := SanitizeMultilineDisplayText("line1\\r\nline2\n")
	bare := SanitizeMultilineDisplayText("line1\rline2\n")

	for name, got := range map[string]string{"crlf": crlf, "lf": lf, "lit": lit, "bare": bare} {
		if strings.ContainsRune(got, '\r') {
			t.Fatalf("%s emitted raw CR: %q", name, got)
		}
	}
	if crlf == lf {
		t.Fatalf("SanitizeMultilineDisplayText mapped CRLF and LF identically: %q", crlf)
	}
	if crlf == lit {
		t.Fatalf("SanitizeMultilineDisplayText collided CRLF with literal \\r+LF: %q", crlf)
	}
	if !strings.Contains(bare, `\r`) {
		t.Fatalf("SanitizeMultilineDisplayText did not visibly escape bare CR: %q", bare)
	}
}

func TestDisplayEscapingPreservesDistinctNames(t *testing.T) {
	inputs := []string{
		"alphabeta",
		"alpha\u200dbeta",
		"alpha\u200bbeta",
		`alpha\u200dbeta`,
		"alpha\x1b[31mbeta",
		`alpha\x1b[31mbeta`,
		"alpha\u009b31mbeta",
		"alpha\u202ebeta",
		"alpha\u3164beta",
		"alpha\ufe0fbeta",
		"alpha\U000e0001beta",
		"alpha beta",
		"alpha\nbeta",
		"alpha\tbeta",
		"alpha\rbeta",
		"alpha\u00a0beta",
		`alpha\\beta`,
		`alpha\beta`,
	}
	seen := make(map[string]string, len(inputs))
	for _, in := range inputs {
		out := SanitizeDisplayText(in)
		for _, r := range out {
			if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
				t.Fatalf("SanitizeDisplayText(%q) = %q contains raw unsafe rune U+%04X", in, out, r)
			}
		}
		if prev, dup := seen[out]; dup {
			t.Fatalf("SanitizeDisplayText collapsed distinct inputs %q and %q to %q", prev, in, out)
		}
		seen[out] = in
	}
	if got := SanitizeDisplayText("alpha\u200dbeta"); got != `alpha\u200dbeta` {
		t.Fatalf("SanitizeDisplayText(ZWJ) = %q, want %q", got, `alpha\u200dbeta`)
	}
	if got := SanitizeDisplayText("alpha\x1b[31mbeta"); got != `alpha\x1b[31mbeta` {
		t.Fatalf("SanitizeDisplayText(ESC) = %q, want %q", got, `alpha\x1b[31mbeta`)
	}
	if got := SanitizeDisplayText(`alpha\u200dbeta`); got != `alpha\\u200dbeta` {
		t.Fatalf("SanitizeDisplayText(backslash) = %q, want %q", got, `alpha\\u200dbeta`)
	}
}

func TestSafeSinglePathSegmentAndURLConstruction(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../capabilities", "a/b", `a\b`, "bad\x00seg", "bad\nseg"} {
		if isSafeSinglePathSegment(bad) {
			t.Fatalf("isSafeSinglePathSegment(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"overview", "requests", "0123456789abcdef", "topic?query=1", "topic#frag"} {
		if !isSafeSinglePathSegment(good) {
			t.Fatalf("isSafeSinglePathSegment(%q) = false, want true", good)
		}
	}

	s := &GatewaySession{
		Endpoint: EndpointConfig{
			Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"},
		},
	}
	uStr, err := s.buildPathURL(RouteDocsPrefix+"topic?wait=60#frag", nil)
	if err != nil {
		t.Fatalf("buildPathURL: %v", err)
	}
	if strings.Contains(uStr, "?wait=60") || strings.Contains(uStr, "#frag") {
		t.Fatalf("buildPathURL allowed query/fragment injection: %q", uStr)
	}
}

func TestGetRequestStatusRejectsOldAndMalformedIDs(t *testing.T) {
	called := false
	s := &GatewaySession{
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				called = true
				return nil, errors.New("unexpected network call")
			}),
		},
		Endpoint: EndpointConfig{
			Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"},
		},
	}
	badIDs := []string{
		"",
		strings.Repeat("a", 64),
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ABCDEFGH",
		"abc0defg",
		"abc1defg",
		"abc8defg",
		"abc9defg",
		"abcdefg",
		"abcdefghi",
		"../capabilities",
		"ab23/456",
	}
	for _, id := range badIDs {
		_, err := s.GetRequestStatus(context.Background(), id, 0)
		var apiErr *RemoteAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != errcode.RequestNotFound {
			t.Errorf("GetRequestStatus(%q) err = %v, want 404 request_not_found", id, err)
		}
		_, err = s.WaitRequestStatus(context.Background(), id, 60)
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != errcode.RequestNotFound {
			t.Errorf("WaitRequestStatus(%q) err = %v, want 404 request_not_found", id, err)
		}
	}
	if called {
		t.Fatal("invalid request ID triggered an HTTP request")
	}
}

func TestForwardCompatibleServerJSONDecoding(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	reqID := "cccccccc"
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		switch r.URL.Path {
		case RouteCapabilities:
			p, apiErr := gw.svc.AuthenticateRequest(r)
			if apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{
				"principal_id": %q,
				"name": %q,
				"client": %q,
				"enrolled_at": %q,
				"not_before": %q,
				"not_after": %q,
				"enrollment_expires_at": %q,
				"permissions": [],
				"github_scope": "all",
				"repo_policies": [],
				"boxes": [],
				"secrets": [{"name":"s","destinations":["https://a.example"],"raw":true,"future_secret_flag":"v2"}],
				"lifetimes": {"idle":"1h","max":"365d"},
				"live_grants": [{"permission":"token:raw","target":"s","lifetime":"1h","refresh":false,"remaining_redemptions":5}],
				"future_gateway_capability": {"version": 99}
			}`, p.ID(), p.Name(), p.Client(),
				p.EnrolledAt().Format(time.RFC3339Nano),
				p.NotBefore().Format(time.RFC3339Nano),
				p.NotAfter().Format(time.RFC3339Nano),
				p.EnrolledAt().Add(30*24*time.Hour).Format(time.RFC3339Nano))
			return
		case RouteIntents:
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"approved","future_submission_field":123,"pairs":[{"permission":"token:raw","target":"s","lifetime":"1h","refresh":false,"outcome":"new","grant_id":"gr_1","max_redemptions":5}]}`))
			return
		case RouteRequests + "/" + reqID:
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"request_id":%q,"status":"approved","created_at":%q,"expires_at":%q,"future_status_field":"ok","pairs":[]}`,
				reqID, baseNow.Format(time.RFC3339), baseNow.Add(time.Hour).Format(time.RFC3339))
			return
		}
		next.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	// Duplicate Init exercises probeActiveIdentityMTLS decoding CapabilitiesResponse with unknown fields.
	if res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil || res.Outcome != InitKept {
		t.Fatalf("duplicate Init failed to decode forward-compatible capabilities: %v", err)
	}

	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	if _, err := sess.GetCapabilities(context.Background()); err != nil {
		t.Fatalf("GetCapabilities rejected additive server fields: %v", err)
	}
	if _, err := sess.CreateIntent(t.Context(), CreateIntentInput{Policy: `allow() :- request("sign.commit").`}); err != nil {
		t.Fatalf("forward-compatible policy response: %v", err)
	}
	if _, err := sess.GetRequestStatus(context.Background(), reqID, 0); err != nil {
		t.Fatalf("GetRequestStatus rejected additive server fields: %v", err)
	}
}

func TestListAllRequestsPaginationCycleAndMaxPages(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	var mode string
	var limitsSeen []int
	var mu sync.Mutex

	items := []RequestView{
		{
			RequestID:      "aaaaaaaa",
			Status:         RequestStatePending,
			CreatedAt:      baseNow,
			ExpiresAt:      baseNow.Add(time.Hour),
			TerminalReason: strings.Repeat("x", 300),
		},
		{
			RequestID:      "bbbbbbbb",
			Status:         RequestStateApproved,
			CreatedAt:      baseNow,
			ExpiresAt:      baseNow.Add(time.Hour),
			TerminalReason: strings.Repeat("y", 300),
		},
		{
			RequestID:      "cccccccc",
			Status:         RequestStateDeclined,
			CreatedAt:      baseNow,
			ExpiresAt:      baseNow.Add(time.Hour),
			TerminalReason: strings.Repeat("z", 300),
		},
	}

	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == RouteRequests && r.Method == http.MethodGet {
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			cur := r.URL.Query().Get("cursor")
			mu.Lock()
			m := mode
			limitsSeen = append(limitsSeen, lim)
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			switch m {
			case "paged":
				idx := 0
				if cur != "" {
					idx, _ = strconv.Atoi(cur)
				}
				end := min(idx+lim, len(items))
				next := ""
				if end < len(items) {
					next = strconv.Itoa(end)
				}
				_ = json.NewEncoder(w).Encode(RequestPage{Requests: items[idx:end], NextCursor: next})
			case "cycle":
				// 2-step cycle: "" -> "c1" -> "c2" -> "c1"
				next := "c1"
				if cur == "c1" {
					next = "c2"
				}
				_ = json.NewEncoder(w).Encode(RequestPage{Requests: items[:1], NextCursor: next})
			case "infinite":
				idx, _ := strconv.Atoi(cur)
				_ = json.NewEncoder(w).Encode(RequestPage{Requests: items[:1], NextCursor: strconv.Itoa(idx + 1)})
			}
			return
		}
		next.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	// 1. Multi-page pagination via ListRequests collects all items in order.
	mu.Lock()
	mode = "paged"
	limitsSeen = nil
	mu.Unlock()
	got, err := sess.listAllRequestsWithMaxPages(context.Background(), 2, 10)
	if err != nil {
		t.Fatalf("listAllRequestsWithMaxPages: %v", err)
	}
	if len(got) != 3 || got[0].RequestID != items[0].RequestID || got[2].RequestID != items[2].RequestID {
		t.Fatalf("unexpected paged items: %+v", got)
	}
	mu.Lock()
	gotLimits := append([]int(nil), limitsSeen...)
	mu.Unlock()
	if len(gotLimits) != 2 || gotLimits[0] != 2 || gotLimits[1] != 2 {
		t.Fatalf("expected two 2-item page requests, got limits=%v", gotLimits)
	}

	// 2. Non-adjacent cursor cycle (c1 -> c2 -> c1) is detected.
	mu.Lock()
	mode = "cycle"
	mu.Unlock()
	if _, err := sess.ListAllRequests(context.Background()); err == nil || !strings.Contains(err.Error(), "repeating pagination cursor") {
		t.Fatalf("expected cursor cycle error, got %v", err)
	}

	// 3. Page-limit exhaustion with outstanding cursor returns explicit error.
	mu.Lock()
	mode = "infinite"
	mu.Unlock()
	if _, err := sess.listAllRequestsWithMaxPages(context.Background(), 2, 4); err == nil || !strings.Contains(err.Error(), "exceeded maximum page limit") {
		t.Fatalf("expected page limit error, got %v", err)
	}
}

func TestWaitRequestStatusRapidPendingBackoff409AndRetryAfter(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	reqID := "aaaaaaaa"
	var mode atomic.Value
	mode.Store("sequence")
	var pollCalls atomic.Int32
	const blockID = "bbbbbbbb"
	entered := make(chan struct{})

	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == RouteRequests+"/"+blockID {
			close(entered)
			<-r.Context().Done()
			return
		}
		if r.URL.Path == RouteRequests+"/"+reqID {
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			n := pollCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch mode.Load().(string) {
			case "sequence":
				switch n {
				case 1:
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"error":{"code":"access_changed","message":"reloaded"}}`))
				case 2:
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"error":{"code":"limit_reached","message":"two polls active"}}`))
				case 3, 4:
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(RequestView{
						RequestID: reqID,
						Status:    RequestStatePending,
						CreatedAt: baseNow,
						ExpiresAt: baseNow.Add(10 * time.Minute),
						Pairs:     []RequestPairResult{{Permission: "sign:commit", Lifetime: "default", Outcome: "new"}},
					})
				default:
					w.WriteHeader(http.StatusOK)
					term := baseNow.Add(2 * time.Second)
					_ = json.NewEncoder(w).Encode(RequestView{
						RequestID:  reqID,
						Status:     RequestStateApproved,
						CreatedAt:  baseNow,
						ExpiresAt:  baseNow.Add(10 * time.Minute),
						TerminalAt: &term,
						Pairs:      []RequestPairResult{{Permission: "sign:commit", Lifetime: "default", Outcome: "new", GrantID: "gr_" + strings.Repeat("a", 64)}},
					})
				}
			case "rapid_spin":
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(RequestView{
					RequestID: reqID,
					Status:    RequestStatePending,
					CreatedAt: baseNow,
					ExpiresAt: baseNow.Add(10 * time.Minute),
				})
			case "retry_after_large":
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"slow down"}}`))
			case "retry_after_overflow":
				w.Header().Set("Retry-After", "999999999999999999999999999")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"huge"}}`))
			}
			return
		}
		next.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	// 1. Sequence: 409 backoff (50ms) + 429 Retry-After=1 (1s) + two immediate
	// 200 pending responses (50ms + 100ms minimum delay) -> 200 approved.
	fastPolicy := waitBackoffPolicy{
		minPollInterval:      5 * time.Second,
		rapidInitBackoff:     50 * time.Millisecond,
		maxRapidPollBackoff:  200 * time.Millisecond,
		maxRapidPendingPolls: 5,
		conflictInitBackoff:  50 * time.Millisecond,
		conflictMaxBackoff:   200 * time.Millisecond,
		rateLimitInitBackoff: 50 * time.Millisecond,
		rateLimitMaxBackoff:  200 * time.Millisecond,
		maxRateLimitBudget:   5 * time.Second,
	}
	start := time.Now()
	view, err := sess.waitRequestStatusWithPolicy(context.Background(), reqID, 60, fastPolicy)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("WaitRequestStatus: %v", err)
	}
	if view.Status != RequestStateApproved || pollCalls.Load() != 5 {
		t.Fatalf("status=%s pollCalls=%d, want approved after 5 calls", view.Status, pollCalls.Load())
	}
	// Must have slept 50ms (409) + 1000ms (Retry-After: 1) + 50ms + 100ms (two immediate pending).
	if elapsed < 1150*time.Millisecond {
		t.Fatalf("WaitRequestStatus did not enforce backoff delays: elapsed=%s", elapsed)
	}

	// 2. Rapid immediate 200 pending stops after maxRapidPendingPolls instead of spinning forever.
	pollCalls.Store(0)
	mode.Store("rapid_spin")
	tinyPolicy := fastPolicy
	tinyPolicy.rapidInitBackoff = 10 * time.Millisecond
	tinyPolicy.maxRapidPollBackoff = 20 * time.Millisecond
	tinyPolicy.maxRapidPendingPolls = 3
	if _, err := sess.waitRequestStatusWithPolicy(context.Background(), reqID, 60, tinyPolicy); err == nil || !strings.Contains(err.Error(), "too many immediate pending") {
		t.Fatalf("expected rapid pending cap error, got %v", err)
	}
	if pollCalls.Load() != 4 {
		t.Fatalf("rapid_spin pollCalls = %d, want 4 (3 retries + abort)", pollCalls.Load())
	}

	// 3. Retry-After > MaxWaitPollSeconds (120s > 60s) returns immediately without early retry.
	pollCalls.Store(0)
	mode.Store("retry_after_large")
	_, err = sess.WaitRequestStatus(context.Background(), reqID, 60)
	var apiErr *RemoteAPIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.RetryAfter != 120 || pollCalls.Load() != 1 {
		t.Fatalf("expected immediate 429 RetryAfter=120 after 1 call, got err=%v calls=%d", err, pollCalls.Load())
	}

	// 4. Huge Retry-After (integer overflow guard) clamps safely and returns immediately on call 1.
	pollCalls.Store(0)
	mode.Store("retry_after_overflow")
	_, err = sess.WaitRequestStatus(context.Background(), reqID, 60)
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.RetryAfter != maxParsedRetryAfterSeconds || pollCalls.Load() != 1 {
		t.Fatalf("expected clamped RetryAfter=%d after 1 call, got err=%v (%+v) calls=%d", maxParsedRetryAfterSeconds, err, apiErr, pollCalls.Load())
	}

	// 5. Context cancellation interrupts an active long-poll immediately.
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, wErr := sess.WaitRequestStatus(ctx, blockID, 60)
		errCh <- wErr
	}()
	<-entered
	cancel()
	if wErr := <-errCh; !errors.Is(wErr, context.Canceled) {
		t.Fatalf("expected context.Canceled on interrupt, got %v", wErr)
	}
}

type realAPITestServer struct {
	t           *testing.T
	origin      string
	pinFile     string
	token       string
	approver    string
	nsDir       string
	namespaceID string

	mu   sync.Mutex
	now  time.Time
	ca   *agentpki.CA
	mgr  *credservice.Manager
	reqs atomic.Int64

	waitHookMu sync.Mutex
	waitHooks  map[string]func()
}

func testEd25519KeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func startRealAPITestServer(t *testing.T, baseNow time.Time) *realAPITestServer {
	t.Helper()
	return startRealAPITestServerWith(t, baseNow, nil)
}

// startRealAPITestServerWith is startRealAPITestServer with policy changed
// by configure (when not nil) before Baxter starts.
func startRealAPITestServerWith(t *testing.T, baseNow time.Time, configure func(*config.Config)) *realAPITestServer {
	t.Helper()

	dir := t.TempDir()
	nsDir := filepath.Join(dir, "namestore")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatalf("namestore.Init: %v", err)
	}
	ca, err := agentpki.GenerateCA("real-api-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-24 * time.Hour),
		NotAfter:              baseNow.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "server-pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	srvTLSCert := tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	rawLn := quictest.Listen(t)
	origin := "https://" + rawLn.LocalAddr().String()
	token := "gwc_real_api_bootstrap_secret_0123456789______A"
	approver := "alice"

	rt := &realAPITestServer{
		t:           t,
		origin:      origin,
		pinFile:     pinFile,
		token:       token,
		approver:    approver,
		nsDir:       nsDir,
		namespaceID: rep.NamespaceID,
		now:         baseNow,
		ca:          ca,
		waitHooks:   make(map[string]func()),
	}

	cfg := &config.Config{
		Database: enrolled.Database(),
		Instance: "test-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		Agent: config.AgentConfig{
			HTTPSOrigin: origin,
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-test",
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))},
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{
				Name:  "Baxter Signer",
				Email: "signer@example.com",
			},
			Repos: map[string]githubpolicy.RepoPolicy{
				"example/auto-repo": {AllowedBases: []string{"main"}},
			},
		},
		Signing: sshpolicy.SigningConfig{
			Key: secret.New(testEd25519KeyPEM(t)),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: secret.New("k")}},
			},
		},
		AWS: aws.Config{RoleARN: "arn:aws:iam::123456789012:role/fixture"},
		Secrets: map[string]secretpolicy.SecretConfig{
			"api-token": {
				Value:        secret.New("super-secret-upstream-api-value"),
				Destinations: []string{"https://api.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New("hetzner-secret-tok"), ScopeLabelKeys: []string{"env"}},
			},
		},
		Owner: approver,
		Clients: map[string]config.ClientConfig{
			"dev-client": {
				Policy: `allow() :- request("baxter.catalog").
allow() :- request("gh.read","example/auto-repo").
approval() :- request(_).`,
				TokenHash: config.HashClientToken(token),
			},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    nsDir,
			NamespaceID:     rep.NamespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(7 * 24 * time.Hour),
			MaxIdentityAge:  config.Duration(30 * 24 * time.Hour),
			EnrollRateLimit: 100,
		},
	}

	if configure != nil {
		configure(cfg)
	}
	mgr, err := credservice.NewUnlocked(
		cfg,
		auditlog.New(io.Discard, 50),
		credservice.WithClock(rt.Now),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			switch strings.ToLower(slug) {
			case "example/auto-repo":
				return 1001, nil
			case "example/manual-repo":
				return 1002, nil
			case "example/test-repo":
				return 1003, nil
			case "example/missing":
				return 0, githubpolicy.ErrRepoNotFound
			default:
				return 0, errors.New("upstream error with gwc_secret_in_upstream_err")
			}
		}),
	)
	if err != nil {
		_ = rawLn.Close()
		t.Fatalf("credservice.NewUnlocked: %v", err)
	}
	rt.mgr = mgr

	agentOpts := mgr.AgentTLSOptions()
	agentOpts.Time = rt.Now
	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, agentOpts)
	if err != nil {
		_ = rawLn.Close()
		_ = mgr.Close()
		t.Fatalf("AgentServerConfig: %v", err)
	}

	baseHandler := mgr.AgentHandler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt.reqs.Add(1)
		if reqID, ok := strings.CutPrefix(r.URL.Path, RouteRequests+"/"); ok && r.URL.Query().Get("wait") != "" {
			rt.waitHookMu.Lock()
			fn := rt.waitHooks[reqID]
			delete(rt.waitHooks, reqID)
			rt.waitHookMu.Unlock()
			if fn != nil {
				go fn()
			}
		}
		baseHandler.ServeHTTP(w, r)
	})
	t.Cleanup(func() { _ = mgr.Close() })
	quictest.Serve(t, rawLn, tlsCfg, handler, nil)
	return rt
}

func (rt *realAPITestServer) onFirstWait(reqID string, fn func()) {
	rt.waitHookMu.Lock()
	rt.waitHooks[reqID] = fn
	rt.waitHookMu.Unlock()
}

func (rt *realAPITestServer) Now() time.Time {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.now
}

func (rt *realAPITestServer) env(gwDir string) GetenvFunc {
	return makeMapGetenv(map[string]string{
		EnvOrigin:      rt.origin,
		EnvServerCert:  rt.pinFile,
		EnvClientToken: rt.token,
		EnvDir:         gwDir,
	})
}

func (rt *realAPITestServer) envNoToken(gwDir string) GetenvFunc {
	return makeMapGetenv(map[string]string{
		EnvOrigin:     rt.origin,
		EnvServerCert: rt.pinFile,
		EnvDir:        gwDir,
	})
}

func TestPolicyReviewRejectReleaseAndWaitOverQUIC(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	rt := startRealAPITestServer(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")

	// 1. Enroll workspace and verify duplicate Init probes GET /gw/v1/capabilities
	// on the real credservice.AgentHandler() and refuses replacement.
	initRes, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: rt.env(gwDir),
		Now:    rt.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: rt.env(gwDir),
		Now:    rt.Now,
	}); err != nil || res.Outcome != InitKept {
		t.Fatalf("expected duplicate Init to refuse via real GET /gw/v1/capabilities, got %v", err)
	}

	var warnBuf bytes.Buffer
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   rt.envNoToken(gwDir),
		Now:      rt.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	// 2. Capabilities & Docs against real credservice.AgentHandler().
	caps, err := sess.GetCapabilities(context.Background())
	if err != nil {
		t.Fatalf("GetCapabilities: %v", err)
	}
	if caps.PrincipalID != initRes.PrincipalID || caps.Name != initRes.Name || caps.Client != "dev-client" {
		t.Fatalf("unexpected capabilities identity: %+v", caps)
	}
	if caps.CommitIdentity == nil || caps.SigningPublicKey == "" || caps.Policy == "" {
		t.Fatalf("expected populated signing and permission catalog: %+v", caps)
	}
	for _, topic := range []string{"", "overview", "enrollment", "requests"} {
		doc, err := sess.GetDocs(context.Background(), topic)
		if err != nil {
			t.Fatalf("GetDocs(%q): %v", topic, err)
		}
		if !strings.HasPrefix(doc, "# ") {
			t.Fatalf("GetDocs(%q) unexpected markdown: %q", topic, doc)
		}
	}
	for _, badTopic := range []string{"unknown-topic", "../enroll", ".."} {
		_, err := sess.GetDocs(context.Background(), badTopic)
		var apiErr *RemoteAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != errcode.TopicNotFound {
			t.Fatalf("GetDocs(%q) err = %v, want 404 topic_not_found", badTopic, err)
		}
	}

	ctx := t.Context()
	// Duplicate and mis-cased keys must fail the strict decoder on the new submission endpoint.
	for _, raw := range []string{`{"policy":"deny().","policy":"allow()."}`, `{"Policy":"allow()."}`} {
		var out CreateIntentResult
		err := sess.doJSONRequest(ctx, sess.HTTPClient, http.MethodPost, sess.Endpoint.Origin.Canonical+RouteIntents, rawJSONBody(raw), maxAuthenticatedResponseBytes, &out)
		var apiErr *RemoteAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != 400 {
			t.Fatalf("invalid input accepted: %v", err)
		}
	}
	if _, err := sess.CreateIntent(ctx, CreateIntentInput{Policy: "bad\xffpolicy"}); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("invalid UTF-8: %v", err)
	}
	if _, err := sess.CreateIntent(ctx, CreateIntentInput{Policy: `allow() :- request("unknown").`}); err == nil {
		t.Fatal("accepted unknown operation")
	}
	if list, err := sess.ListAllRequests(ctx); err != nil || len(list) != 0 {
		t.Fatalf("invalid submissions created requests: %+v %v", list, err)
	}
	submit := func(program string) CreateIntentResult {
		t.Helper()
		r, err := sess.CreateIntent(ctx, CreateIntentInput{Policy: program})
		if err != nil || r.Status != RequestStatePending || r.RequestID == "" || r.ApprovalURL == "" {
			t.Fatalf("submit policy: %+v, %v", r, err)
		}
		return r
	}
	const program = `allow() :- request("gh.read","example/manual-repo").`
	first := submit(program)
	// A retry never changes the approved text or adds a new instruction.
	if dup := submit(program); dup.PendingID != first.PendingID {
		t.Fatal("identical retry created a second request")
	}
	act := func(sub CreateIntentResult, approve bool, want RequestState) {
		t.Helper()
		result := make(chan error, 1)
		rt.onFirstWait(sub.RequestID, func() {
			view, e := rt.mgr.ReviewRequest(ctx, sub.PendingID, rt.approver, nil)
			if e != nil {
				result <- e
				return
			}
			bound := credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce)
			if approve {
				_, e = rt.mgr.ApproveRequest(bound, sub.PendingID, rt.approver, nil)
			} else {
				e = rt.mgr.DeclineRequest(bound, sub.PendingID, rt.approver, nil)
			}
			result <- e
		})
		wait, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		view, e := sess.WaitRequestStatus(wait, sub.RequestID, 3)
		if e != nil {
			t.Fatal(e)
		}
		if e := <-result; e != nil || view.Status != want {
			t.Fatalf("wait: %+v %v", view, e)
		}
	}
	act(first, true, RequestStateApproved)
	second := submit(`allow() :- request("sign.commit").`)
	act(second, false, RequestStateDeclined)
	live, err := sess.ListIntents(ctx)
	if err != nil || len(live.Intents) != 1 || live.Intents[0].Policy != program {
		t.Fatalf("active policy: %+v %v", live, err)
	}
	pending3 := submit(`allow() :- request("sign.tag").`)
	all, err := sess.ListAllRequests(ctx)
	if err != nil || len(all) != 4 || all[0].RequestID != pending3.RequestID {
		t.Fatalf("history: %+v %v", all, err)
	}
	page, err := sess.ListRequests(ctx, 1, "")
	if err != nil || page.NextCursor == "" || len(page.Requests) != 1 {
		t.Fatalf("first page: %+v %v", page, err)
	}
	next, err := sess.ListRequests(ctx, 1, page.NextCursor)
	if err != nil || len(next.Requests) != 1 || next.Requests[0].RequestID == page.Requests[0].RequestID {
		t.Fatalf("next page: %+v %v", next, err)
	}

	// Deterministic clear cancellation once server receives ?wait= for pending3.
	waitEntered := make(chan struct{})
	rt.onFirstWait(pending3.RequestID, func() {
		close(waitEntered)
	})
	waitCh := make(chan RequestView, 1)
	waitErrCh := make(chan error, 1)
	go func() {
		v, wErr := sess.WaitRequestStatus(context.Background(), pending3.RequestID, 60)
		if wErr != nil {
			waitErrCh <- wErr
			return
		}
		waitCh <- v
	}()
	<-waitEntered
	cleared, err := sess.ClearPending(context.Background())
	if err != nil {
		t.Fatalf("ClearPending: %v", err)
	}
	if len(cleared.CanceledRequestIDs) != 1 || cleared.CanceledRequestIDs[0] != pending3.RequestID {
		t.Fatalf("expected pending3 canceled by ClearPending, got %+v", cleared)
	}
	select {
	case wErr := <-waitErrCh:
		t.Fatalf("WaitRequestStatus on clear failed: %v", wErr)
	case waited3 := <-waitCh:
		if waited3.Status != RequestStateCanceled || waited3.TerminalReason != "cleared_by_identity" {
			t.Fatalf("expected canceled status, got %+v", waited3)
		}
	}

	if _, err := sess.Release(ctx, ReleaseInput{All: true}); err != nil {
		t.Fatal(err)
	}
	if active, err := sess.ListIntents(ctx); err != nil || len(active.Intents) != 1 {
		t.Fatalf("ending operations changed the approved policy: %+v %v", active, err)
	}
	if _, err := sess.DeleteIntent(ctx, live.Intents[0].ID); err != nil {
		t.Fatal(err)
	}
	if active, err := sess.ListIntents(ctx); err != nil || len(active.Intents) != 0 {
		t.Fatalf("policy still active after revocation: %+v %v", active, err)
	}
}

// A child or the foreground command can rotate the shared workspace's key
// while an approval poll is still bound to the old mTLS connection.
func TestPendingWaitAcrossCommandRotation(t *testing.T) {
	t.Run("foreground", func(t *testing.T) { checkPendingWaitAcrossRotation(t, false) })
	t.Run("shared workspace", func(t *testing.T) { checkPendingWaitAcrossRotation(t, true) })
}

func checkPendingWaitAcrossRotation(t *testing.T, shared bool) {
	rt := startRealAPITestServer(t, time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	state := filepath.Join(dir, ".bx")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := Init(ctx, InitOptions{Cwd: dir, Getenv: rt.env(state), Now: rt.Now}); err != nil {
		t.Fatal(err)
	}
	advance := func(d time.Duration) {
		rt.mu.Lock()
		rt.now = rt.now.Add(d)
		rt.mu.Unlock()
	}
	// Start the wait one minute before renewal. Advance the test clock
	// and force rotation only once the gateway has received the poll.
	advance(14 * time.Minute)
	ctx, stop := WithCommandRotation(ctx)
	defer stop()
	opts := SessionOptions{Cwd: dir, Mode: CallModeControl, Getenv: rt.envNoToken(state), Now: rt.Now}
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.CreateIntent(ctx, CreateIntentInput{Policy: `allow() :- request("gh.read","example/manual-repo").`}); err != nil {
		t.Fatal(err)
	}
	page, err := s.ListRequests(ctx, 1, "")
	if err != nil || len(page.Requests) != 1 {
		t.Fatalf("list: %v", err)
	}
	pending := page.Requests[0]
	prior := s.generation()
	entered := make(chan struct{})
	rt.onFirstWait("pending/"+pending.PendingID, func() { close(entered) })
	type result struct {
		view RequestView
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		view, err := s.WaitPendingStatus(ctx, pending.PendingID, pending.PendingGeneration, 3)
		ch <- result{view, err}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("no pending poll")
	}
	advance(time.Minute)
	if shared {
		// A separate command sharing this workspace renews and confirms the new key.
		other, err := OpenGatewaySession(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		if _, err := other.GetCapabilities(ctx); err != nil {
			t.Fatal(err)
		}
	} else if !s.rotation.refresh(s.Workspace.Path, s.Endpoint, rt.Now, prior) {
		t.Fatal("failed to rotate")
	}
	review, err := rt.mgr.ReviewRequest(ctx, pending.PendingID, rt.approver, nil)
	if err != nil {
		t.Fatal(err)
	}
	bound := credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, review.Terms), review.RequestNonce)
	want := RequestStateApproved
	if shared {
		want = RequestStateDeclined
		err = rt.mgr.DeclineRequest(bound, pending.PendingID, rt.approver, nil)
	} else {
		_, err = rt.mgr.ApproveRequest(bound, pending.PendingID, rt.approver, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := <-ch; got.err != nil || got.view.Status != want {
		t.Fatalf("wait = %v, %v, want %v", got.view.Status, got.err, want)
	}
	current := s.generation()
	if current.Record.LeafSPKI == prior.Record.LeafSPKI || current.Record.PrincipalID != prior.Record.PrincipalID {
		t.Fatal("expected a new certificate for the same enrollment")
	}
}

// An inactive identity by itself is not a reason to keep waiting. A new
// workspace or principal cannot recover an old request.
func TestWaitRetriesOnlyRenewedLeaf(t *testing.T) {
	for _, tc := range []struct {
		name, workspace, principal, leaf, code string
		want                                   int
	}{
		{"unchanged", "ws", "agent", "old", "identity_inactive", 1},
		{"workspace replaced", "different", "agent", "new", "identity_inactive", 1},
		{"principal changed", "ws", "other", "new", "identity_inactive", 1},
		{"policy denied", "ws", "agent", "new", "permission_denied", 1},
		{"renewed but still inactive", "ws", "agent", "new", "identity_inactive", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := new(commandRotation)
			r.current.Store(&LoadedGeneration{ID: "ws", Record: GenerationRecord{PrincipalID: "agent", LeafSPKI: "old"}})
			calls := 0
			client := &http.Client{Transport: httpRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > tc.want || req.Method != http.MethodGet || req.URL.Path != RouteRequests+"/aaaaaaaa" {
					t.Fatal("unexpected request")
				}
				r.current.Store(&LoadedGeneration{ID: tc.workspace, Record: GenerationRecord{PrincipalID: tc.principal, LeafSPKI: tc.leaf}})
				return waitOutageResponse(http.StatusForbidden, `{"error":{"code":"`+tc.code+`","message":"denied"}}`), nil
			})}
			sess := &GatewaySession{
				Endpoint:    EndpointConfig{Origin: tlsutil.CanonicalOrigin{Canonical: "https://gw.example"}},
				HTTPClient:  client,
				rotation:    r,
				pollClients: map[time.Duration]*http.Client{time.Second: client},
			}
			_, err := sess.WaitRequestStatus(t.Context(), "aaaaaaaa", 1)
			var denied *RemoteAPIError
			if !errors.As(err, &denied) || denied.Status != http.StatusForbidden || calls != tc.want {
				t.Fatalf("got %d polls and %v, want %d polls ending in 403", calls, err, tc.want)
			}
		})
	}
}

func TestInitTransportProbeErrorPreservesTypedCause(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	env := map[string]string{
		EnvOrigin:      gw.origin,
		EnvServerCert:  gw.pinFile,
		EnvClientToken: gw.token,
		EnvDir:         filepath.Join(workDir, ".bx"),
	}
	if _, err := Init(t.Context(), InitOptions{
		Cwd:    workDir,
		Getenv: makeMapGetenv(env),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("first Init: %v", err)
	}

	// Bound the probe ourselves. An unreachable UDP address may silently
	// discard the handshake rather than reporting a connection refusal.
	gw.server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := Init(ctx, InitOptions{
		Cwd:    workDir,
		Getenv: makeMapGetenv(env),
		Now:    gw.Now,
	})
	if err == nil {
		t.Fatal("re-Init with stopped Baxter succeeded, want transport probe error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("re-Init transport probe error = %v, want deadline exceeded", err)
	}
}

func TestWaitPendingMissingIDIsProtocolError(t *testing.T) {
	s := &GatewaySession{
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("attempted to poll without a pending ID")
			return nil, nil
		})},
		Endpoint: EndpointConfig{Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"}},
	}
	_, err := s.WaitPendingStatus(t.Context(), "", strings.Repeat("a", 64), 1)
	var protocolErr *ProtocolError
	if !errors.As(err, &protocolErr) {
		t.Fatalf("wait error = %v, want a protocol error", err)
	}
}

func TestRemovedDiffCredentialCodeUsesGenericError(t *testing.T) {
	err := &RemoteAPIError{Status: http.StatusUnprocessableEntity, RawCode: "diff_contains_credentials"}
	if got := err.Error(); got != "Baxter error (422 diff_contains_credentials)" {
		t.Fatalf("unknown diff error = %q, want the generic unknown-code form", got)
	}
}

func TestPolicyRequestsOutlastControlTimeout(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path != RouteTokenize {
			next.ServeHTTP(w, r)
			return
		}
		select {
		case <-time.After(500 * time.Millisecond):
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"secrets":[]}`)
		case <-r.Context().Done():
		}
	})
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(t.Context(), InitOptions{Cwd: workDir, Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
		t.Fatal(err)
	}
	sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	saved := defaultControlTimeout
	defaultControlTimeout = 100 * time.Millisecond
	t.Cleanup(func() { defaultControlTimeout = saved })
	sess.HTTPClient.Timeout = defaultControlTimeout
	if _, err := sess.ListTokenized(t.Context()); err != nil {
		t.Fatalf("short control deadline interrupted a policy check: %v", err)
	}
	if sess.HTTPClient.Timeout != defaultControlTimeout || sess.policyHTTPClient().Timeout != enrollproto.PolicyResponseTimeout {
		t.Fatal("ordinary calls and policy checks must have independent deadlines")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sess.ListTokenized(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation was lost: %v", err)
	}
}

// GET /gw/v1/logs can return 512 MiB, which needs more than the 30-second
// control timeout on a slow link; its client allows Baxter's transfer
// timeout, and no more than a bounded margin beyond it.
func TestGetLogsAllowsLongTransfer(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == RouteLogs {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set(enrollproto.LogsTruncatedHeader, "true")
			_, _ = io.WriteString(w, "{\"msg\":\"a\"}\n")
			return
		}
		next.ServeHTTP(w, r)
	})
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	client, err := sess.logsHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	if client.Timeout != enrollproto.LogsTransferTimeout+enrollproto.PolicyResponseTimeout {
		t.Fatalf("logs client timeout = %v, must cover policy check and transfer", client.Timeout)
	}
	if sess.HTTPClient.Timeout >= enrollproto.LogsTransferTimeout {
		t.Fatalf("control client timeout = %v; only the logs client may wait that long", sess.HTTPClient.Timeout)
	}
	var result strings.Builder
	truncated, err := sess.GetLogs(context.Background(), "", "", func(line []byte) error { _, err := result.Write(line); return err })
	got := result.String()
	if err != nil || got != "{\"msg\":\"a\"}\n" || !truncated {
		t.Fatalf("GetLogs = %+v, %v", got, err)
	}
}

// GetLogs itself must use the long-transfer client: a body that keeps
// arriving after the ordinary control timeout still reads in full, while
// the session's control client gives up on the same response.
func TestGetLogsOutlastsControlTimeout(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))
	const (
		delay = 3 * time.Second
		first = "{\"msg\":\"a\"}\n"
		last  = "{\"msg\":\"b\"}\n"
		want  = first + last
	)
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == RouteLogs {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("Content-Length", strconv.Itoa(len(want)))
			_, _ = io.WriteString(w, first)
			_ = http.NewResponseController(w).Flush()
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, last)
			return
		}
		next.ServeHTTP(w, r)
	})
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	saved := defaultControlTimeout
	defaultControlTimeout = delay / 3
	t.Cleanup(func() { defaultControlTimeout = saved })
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, sess.Endpoint.Origin.Canonical+RouteLogs, nil)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if resp, err := sess.HTTPClient.Do(req); err != nil {
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("control logs request after %v: no response, read 0/%d bytes: %v", time.Since(started), len(want), err)
		}
	} else {
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		var h3err *http3.Error
		cancelled := errors.As(readErr, &h3err) && !h3err.Remote && h3err.ErrorCode == http3.ErrCodeRequestCanceled
		if resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(want)) ||
			len(body) == len(want) || !bytes.HasPrefix([]byte(want), body) ||
			!(errors.Is(readErr, context.DeadlineExceeded) || errors.Is(readErr, io.ErrUnexpectedEOF) || cancelled) {
			t.Errorf("control logs response after %v (timeout %v): status %d, Content-Length %d, read %d/%d bytes %q, error %v; want an interrupted HTTP 200 response", time.Since(started), defaultControlTimeout, resp.StatusCode, resp.ContentLength, len(body), len(want), body, readErr)
		}
	}
	started = time.Now()
	var result strings.Builder
	truncated, err := sess.GetLogs(context.Background(), "", "", func(line []byte) error { _, err := result.Write(line); return err })
	got := result.String()
	if err != nil || got != want || truncated {
		t.Fatalf("GetLogs after %v: read %d/%d bytes %q, error %v; want both records", time.Since(started), len(got), len(want), got, err)
	}
}
func TestStreamLogLines(t *testing.T) {
	const input = "first\nsecond\n"
	for _, tc := range []struct {
		body  string
		limit int64
		want  string
		err   error
	}{
		{input, int64(len(input)), input, nil},
		{input, int64(len(input) - 1), "first\n", errResponseTooLarge},
		{"first\npartial", 1024, "first\n", io.ErrUnexpectedEOF},
		{"first\npartial", 6, "first\n", errResponseTooLarge},
		{"", 0, "", nil},
	} {
		var got strings.Builder
		err := streamLogLines(strings.NewReader(tc.body), tc.limit, func(line []byte) error { _, err := got.Write(line); return err })
		if got.String() != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("body %q limit %d: emitted %q, err %v", tc.body, tc.limit, got.String(), err)
		}
	}
	n := 0
	err := streamLogLines(strings.NewReader(input), 128, func([]byte) error { n++; return io.ErrClosedPipe })
	if n != 1 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("emitter failed after %d lines: %v", n, err)
	}
}
