package gwclient

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/grants/grantval"

	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/github/githubapi"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/tlsutil"
)

func TestEncodeGitHubRequestEscapedCapAndErrorClassification(t *testing.T) {
	// Raw body is well under 256 KiB (~44 KiB), but control byte 0x01 escapes to 6-byte `\u0001`.
	const prefix = `{"repo":"Acme/widgets","title":"Title","body":"`
	const suffix = `"}`
	budget := githubapi.MaxRequestBytes - len(prefix) - len(suffix)
	exactBody := strings.Repeat("\x01", budget/6) + strings.Repeat("a", budget%6)

	payload, err := EncodeGitHubRequest(githubapi.IssueCreateInput{
		Repo:  "Acme/widgets",
		Title: "Title",
		Body:  &exactBody,
	})
	if err != nil || len(payload) != githubapi.MaxRequestBytes {
		t.Fatalf("exact cap: len=%d, err=%v (want %d, nil)", len(payload), err, githubapi.MaxRequestBytes)
	}

	overBody := exactBody + "a"
	if _, err := EncodeGitHubRequest(githubapi.IssueCreateInput{
		Repo:  "Acme/widgets",
		Title: "Title",
		Body:  &overBody,
	}); !errors.Is(err, ErrGitHubRequestTooLarge) {
		t.Fatalf("expected ErrGitHubRequestTooLarge, got %v", err)
	}

	// Authentication vs grant/policy error classification + shell-safe grant hint formatting.
	grantErr := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(
		`{"error":{"code":"grant_missing","message":"missing","need":[`+
			`{"permission":"github:pull-requests:write","target":"Acme/widgets"},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@agent/app/fix$(id);it's&ok"},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@tag:v1 delete"},`+
			`{"permission":"notgithub:contents:read","target":"Acme/widgets"},`+
			`{"permission":"github:contents:read","target":""},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@bad..branch"},`+
			`{"permission":"BAD ESC\u001b","target":"x"}]}}`,
	))
	if IsAuthenticationError(grantErr) {
		t.Fatal("grant_missing must not be classified as authentication error")
	}
	if !grantErr.isMissingGrant() {
		t.Fatal("expected isMissingGrant true")
	}
	if got := grantErr.grantHint(); got != grantval.AskNobody.Text() {
		t.Errorf("untrusted arguments in hint: %q", got)
	}
	policyErr := &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.PermissionDenied}
	if IsAuthenticationError(policyErr) {
		t.Fatal("permission_denied must not be classified as authentication error")
	}

	upstream422 := parseRemoteAPIError(&http.Response{StatusCode: http.StatusUnprocessableEntity, Header: make(http.Header)}, []byte(
		`{"error":{"code":"upstream_rejected","message":"GitHub rejected the request. Check the target and supplied fields."}}`,
	))
	if IsAuthenticationError(upstream422) || upstream422.isMissingGrant() {
		t.Fatalf("unexpected classification for 422 upstream_rejected: %v", upstream422)
	}
	if got := FormatGitHubAPIError(upstream422); !strings.Contains(got, "422 upstream_rejected") {
		t.Fatalf("FormatGitHubAPIError(422 upstream_rejected) = %q", got)
	}

	upgradeErr := parseRemoteAPIError(&http.Response{
		StatusCode: http.StatusUpgradeRequired,
		Header:     http.Header{gwcompat.MinimumHeader: []string{"v0.1.1"}},
	}, []byte("Upgrade bx to v0.1.1 or later.\n"))
	if IsAuthenticationError(upgradeErr) || upgradeErr.isMissingGrant() {
		t.Fatal("upgrade_required must not be classified as authentication or missing-grant error")
	}
	if got := FormatGitHubAPIError(upgradeErr); !strings.Contains(got, "Upgrade bx to v0.1.1 or later.") {
		t.Fatalf("FormatGitHubAPIError(upgradeErr) = %q", got)
	}

	for _, authErr := range []error{
		ErrWorkspaceNotFound,
		ErrNotEnrolled,
		ErrCertificateExpired,
		&RemoteAPIError{Status: http.StatusUnauthorized, Code: errcode.Unauthorized},
		&RemoteAPIError{Status: http.StatusForbidden, Code: errcode.EnrollmentExpired},
		&RemoteAPIError{Status: http.StatusForbidden, Code: errcode.ClientDisabled},
	} {
		if !IsAuthenticationError(authErr) {
			t.Fatalf("expected IsAuthenticationError true for %v", authErr)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCallGitHubRawEnforces1MiBResultCap(t *testing.T) {
	var respSize int
	sess := &GatewaySession{
		Workspace:  &Workspace{},
		Generation: &LoadedGeneration{ID: "g1"},
		Endpoint:   EndpointConfig{Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"}},
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if version, ok := strings.CutPrefix(r.UserAgent(), "bx/"); !ok || version == "" {
					t.Errorf("unexpected User-Agent %q", r.UserAgent())
				}
				const prefix = `{"excerpt":"`
				const suffix = `"}`
				fill := respSize - len(prefix) - len(suffix)
				body := prefix + strings.Repeat("x", fill) + suffix
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    r,
				}, nil
			}),
		},
	}

	reqBytes, err := EncodeGitHubRequest(githubapi.CILogInput{Repo: "Acme/widgets", JobID: 1})
	if err != nil {
		t.Fatal(err)
	}

	// Exact 1 MiB response succeeds.
	respSize = githubapi.MaxResultBytes
	var okRes githubapi.CILogResult
	if err := sess.CallGitHubRaw(t.Context(), githubapi.CILog, reqBytes, &okRes); err != nil {
		t.Fatalf("exact 1 MiB response failed: %v", err)
	}

	// 1 MiB + 1 byte response is rejected by the 1 MiB GitHub route cap.
	respSize = githubapi.MaxResultBytes + 1
	var bigRes githubapi.CILogResult
	if err := sess.CallGitHubRaw(t.Context(), githubapi.CILog, reqBytes, &bigRes); err == nil {
		t.Fatal("expected 1 MiB + 1 byte response to be rejected")
	}
}

func TestEncodeGitHubRequestRejectsInvalidUTF8(t *testing.T) {
	body := ""
	raw := "work-\xff"
	for _, tc := range []struct {
		name string
		in   any
	}{
		{"pr_create_head", githubapi.PRCreateInput{Repo: "Acme/widgets", Title: "T", Body: &body, Head: raw}},
		{"pr_create_base", githubapi.PRCreateInput{Repo: "Acme/widgets", Title: "T", Body: &body, Head: "feat", Base: raw}},
		{"pr_list_head", githubapi.PRListInput{Repo: "Acme/widgets", Head: raw}},
		{"pr_list_base", githubapi.PRListInput{Repo: "Acme/widgets", Base: raw}},
		{"ci_runs_branch", githubapi.CIRunsInput{Repo: "Acme/widgets", Branch: raw}},
		{"repo_view_branch", githubapi.RepoViewInput{Repo: "Acme/widgets", IncludeReadme: true, Branch: raw}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) = (%q, %v), want ErrInvalidUTF8", tc.name, string(payload), err)
			}
			if errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) unexpectedly matched ErrInvalidJSON: %v", tc.name, err)
			}
		})
	}

	// Non-UTF-8 encoding failures (e.g. unmarshalable channel) must not be classified as ErrInvalidUTF8.
	_, err := EncodeGitHubRequest(struct{ Ch chan int }{Ch: make(chan int)})
	if errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("EncodeGitHubRequest(chan) unexpectedly matched ErrInvalidUTF8: %v", err)
	}
	var semErr *jsonv2.SemanticError
	if !errors.As(err, &semErr) {
		t.Fatalf("EncodeGitHubRequest(chan) = %v, want *jsonv2.SemanticError", err)
	}
}

// User-controlled ref names never become arguments in policy instructions.
func TestGrantHintOmitsTargets(t *testing.T) {
	for _, target := range []string{"o/r@work/$HOME", "o/r@foo'bar", "o/r@$(id)", "o/r@ok\n\x1b[34m"} {
		got := formatGrantHintNeeds([]GrantNeed{{Permission: "github:contents:write", Target: target, Ask: grantval.AskPolicy}})
		if got != grantval.AskPolicy.Text() {
			t.Errorf("%q: %q", target, got)
		}
	}
}
func TestEncodeGitHubRequestDistinguishesUTF8FromSyntaxErrors(t *testing.T) {
	// Invalid UTF-8 in a string or raw JSON value maps to ErrInvalidUTF8 only.
	for _, tc := range []struct {
		name string
		in   any
	}{
		{name: "invalid_utf8_string", in: githubapi.PRCreateInput{Repo: "Acme/widgets", Head: "feat\xff"}},
		{name: "invalid_utf8_raw_message", in: json.RawMessage("\"bad\xff\"")},
		{name: "invalid_utf8_jsontext_value", in: jsontext.Value("\"bad\xff\"")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want ErrInvalidUTF8", tc.name, err)
			}
			if errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) unexpectedly matched ErrInvalidJSON: %v", tc.name, err)
			}
		})
	}

	// Valid ASCII with malformed JSON syntax maps to ErrInvalidJSON, not ErrInvalidUTF8.
	for _, tc := range []struct {
		name string
		in   any
	}{
		{name: "duplicate_members_raw_message", in: json.RawMessage(`{"a":1,"a":2}`)},
		{name: "duplicate_members_jsontext_value", in: jsontext.Value(`{"a":1,"a":2}`)},
		{name: "truncated_object_raw_message", in: json.RawMessage(`{`)},
		{name: "truncated_object_jsontext_value", in: jsontext.Value(`{`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want ErrInvalidJSON", tc.name, err)
			}
			if errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) misclassified ASCII syntax error as ErrInvalidUTF8: %v", tc.name, err)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want wrapped *jsontext.SyntacticError", tc.name, err)
			}
			if got := FormatClientError(err); got != ErrInvalidJSON.Error() {
				t.Fatalf("FormatClientError(%s) = %q, want %q", tc.name, got, ErrInvalidJSON.Error())
			}
		})
	}
}
