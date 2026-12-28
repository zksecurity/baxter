//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/gwclient"
	secretpkg "github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func TestIntegrationRunRaw(t *testing.T) {
	const (
		route      = "/gw/v1/raw/redeem"
		marker     = "RawCredentialCanary7fa931"
		secret     = marker + " with =, 'quotes', a newline\nand unicode λ\n"
		shortValue = "could not execute"
		ref        = "bxref:raw/deploy-key"
	)
	root := t.TempDir()
	gw := buildRunGW(t, root)
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}

	var events []string
	var mu sync.Mutex
	record := func(event string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}
	requireEvents := func(want ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(events, want) {
			t.Fatalf("Baxter actions = %v, want %v", events, want)
		}
		events = nil
	}
	var loseReply atomic.Bool
	var delayReply atomic.Bool
	var replyStatus atomic.Int32
	var expectedPin atomic.Pointer[string]
	f := newConfiguredBearerFixture(t, 3*time.Second, func(cfg *config.Config) {
		cfg.Secrets["deploy-key"] = secretpolicy.SecretConfig{Raw: true, Value: secretpkg.New(secret)}
		cfg.Secrets["short"] = secretpolicy.SecretConfig{Raw: true, Value: secretpkg.New(shortValue)}
		setFixturePolicy(cfg, `allow() :- request("secret.raw", "deploy-key").
allow() :- request("secret.raw","short").
allow() :- request("secret.use","fixture").
allow() :- request("hcloud","fixture","GET").
allow() :- request("baxter.catalog").
allow() :- request("hcloud","other").`)
	}, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == bearerRoute:
				record("mint")
			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, bearerRoute+"/"):
				record("delete")
			case r.URL.Path == route:
				if r.Method != http.MethodPost || r.ProtoMajor != 3 ||
					r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || r.TLS.DidResume ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" ||
					r.Header.Get("X-Idempotency-Key") != "" {
					t.Error("expected a single-use HTTP/3 request with mTLS only")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || bytes.Contains(body, []byte("RAW_")) || bytes.Contains(body, []byte(marker)) {
					t.Error("raw request included variable names or values")
				}
				var batch struct {
					Items []struct {
						Secret        string `json:"secret"`
						Grant         string `json:"grant"`
						MaxValueBytes int    `json:"max_value_bytes"`
					} `json:"items"`
					AllowMissing        bool `json:"allow_missing"`
					AvailableValueBytes int  `json:"available_value_bytes"`
				}
				dec := json.NewDecoder(bytes.NewReader(body))
				dec.DisallowUnknownFields()
				if dec.Decode(&batch) != nil || len(batch.Items) == 0 || batch.AvailableValueBytes < 0 {
					t.Error("raw request did not contain a valid batch")
				}
				for _, item := range batch.Items {
					if !slices.Contains([]string{"deploy-key", "short", "missing"}, item.Secret) ||
						item.MaxValueBytes <= 0 || item.MaxValueBytes > 64<<10 {
						t.Error("unexpected raw selector or byte limit")
					}
					if pin := expectedPin.Load(); item.Grant != "" && (pin == nil || item.Grant != *pin) {
						t.Error("unexpected raw grant pin")
					}
				}
				record(fmt.Sprintf("raw %d", len(batch.Items)))
				switch replyStatus.Swap(0) {
				case http.StatusTooManyRequests:
					w.Header().Set("Retry-After", "7")
					w.WriteHeader(http.StatusTooManyRequests)
					fmt.Fprintf(w, `{"error":{"code":"rate_limited","message":%q}}`, marker)
					return
				case http.StatusInternalServerError:
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprintf(w, `{"error":{"code":"invalid_raw_value","message":%q}}`, marker)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				drop, delay := loseReply.Swap(false), delayReply.Swap(false)
				if drop || delay {
					// Commit using the production route, then lose the only reply.
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, r)
					if rec.Code != http.StatusOK {
						t.Error("redemption did not commit before losing the response")
					}
					if delay {
						select {
						case <-r.Context().Done():
							return
						case <-time.After(4 * time.Second):
							w.WriteHeader(rec.Code)
							_, _ = w.Write(rec.Body.Bytes())
							return
						}
					}
					panic(http.ErrAbortHandler)
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	base := runTestEnv(root, f.gateway)
	run := func(extra []string, args ...string) commandResult {
		t.Helper()
		got := runCommand(t, work, append(slices.Clone(base), extra...), gw, args...)
		if strings.Contains(got.out+got.err, marker) {
			t.Fatal("gw output exposed the raw credential")
		}
		return got
	}
	must := func(extra []string, args ...string) string {
		t.Helper()
		got := run(extra, args...)
		if got.code != 0 || got.err != "" {
			t.Fatalf("gw command returned %d, stdout %q, stderr %q", got.code, got.out, got.err)
		}
		return got.out
	}
	fail := func(code int, diagnostic string, extra []string, args ...string) {
		t.Helper()
		got := run(extra, append([]string{"run"}, args...)...)
		if got.code != code || got.out != "" || !strings.Contains(got.err, diagnostic) {
			t.Fatalf("wanted exit %d and %q, got %d and %q", code, diagnostic, got.code, got.err)
		}
	}
	target := []string{"/bin/sh", "-c", "echo launched"}
	var oversized []string
	for i := range 128 {
		oversized = append(oversized, fmt.Sprintf("RAW_%d=bxref:raw/%s#gr_%s", i, strings.Repeat("a", 30), strings.Repeat("a", 64)))
	}
	fail(2, "batch size limit", oversized, target...)
	fail(1, "workspace", []string{"BX_HCLOUD_PROJECT=fixture"}, target...)
	fail(2, "invalid Hetzner selection", []string{"RAW_PRIMARY=" + ref, "BX_HCLOUD_PROJECT=bad!"}, target...)
	requireEvents()

	must([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init")

	// Authorization is per use. Once the first successful call gives us a
	// grant ID we can also test explicitly pinned references.
	must([]string{"RAW_PRIMARY=" + ref}, "run", "/bin/true")
	requireEvents("raw 1")
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(must(nil, "caps", "--full", "--json")), &caps); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(caps.Secrets, func(sec gwclient.SecretCapability) bool { return sec.Name == "deploy-key" && sec.Raw }) {
		t.Fatal("caps omitted the raw secret")
	}
	var id string
	for _, g := range caps.LiveGrants {
		if g.Permission == "token:raw" && g.Target == "deploy-key" {
			id = g.GrantID
		}
	}
	if id == "" {
		t.Fatal("raw pin not available after use")
	}
	expectedPin.Store(&id)
	pinned := ref + "#" + id
	peer := []string{"BX_DIR=" + filepath.Join(root, "peer", ".bx")}
	if err := os.Mkdir(filepath.Join(root, "peer"), 0o700); err != nil {
		t.Fatal(err)
	}
	must(append(slices.Clone(peer), "BX_CLIENT_TOKEN="+enrolled.Token), "init")

	// A grant ID from another enrollment must never authorize this agent.
	fail(4, "raw access denied", append(slices.Clone(peer), "RAW_PRIMARY="+pinned), target...)
	requireEvents("raw 1")
	fail(2, `malformed reference in "RAW_PRIMARY"`, []string{"RAW_PRIMARY=bxref:raw/invalid#pin"}, target...)
	fail(2, "empty variable name", []string{"=" + ref}, target...)
	fail(2, "BX_ALLOW_MISSING must be 0 or 1", []string{"RAW_PRIMARY=" + ref, "BX_ALLOW_MISSING=true"}, target...)
	fail(127, "program not found", []string{"RAW_PRIMARY=" + ref}, "./missing")
	requireEvents()
	fail(4, `raw access denied for "RAW_MISSING"`,
		[]string{"RAW_PRIMARY=" + ref, "RAW_MISSING=bxref:raw/missing"}, target...)
	requireEvents("raw 2")
	longName := strings.Repeat("X", 32*os.Getpagesize()-len(ref)-2)
	fail(1, "raw values exceed the environment or Baxter response size limit",
		[]string{longName + "=" + ref, "BX_ALLOW_MISSING=1"}, target...)
	requireEvents("raw 1")
	replyStatus.Store(http.StatusTooManyRequests)
	fail(1, "Retry in 7s", []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")
	replyStatus.Store(http.StatusInternalServerError)
	fail(1, "raw secret cannot be delivered as an environment value", []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")

	const nativeCommand = `
test "$(printf %s "$RAW_PRIMARY" | sha256sum)" = "$RAW_DIGEST  -" &&
test "$RAW_PRIMARY" = "$RAW_ALIAS" &&
test "${RAW_MISSING-unset}" = unset &&
test "${BX_CLIENT_TOKEN-unset}" = unset &&
test "$RAW_LITERAL" = "prefix $1" &&
test "$1" = bxref:raw/deploy-key || exit 99
printf 'native stdout\n'
printf 'native stderr\n' >&2
exit 42
`
	args := []string{"/bin/sh", "-c", nativeCommand, "sh", ref}
	digest := fmt.Sprintf("RAW_DIGEST=%x", sha256.Sum256([]byte(secret)))
	common := []string{"BX_ALLOW_MISSING=1", digest,
		"RAW_LITERAL=prefix " + ref, "BX_CA_FILE=/missing-service-ca"}
	direct := append(append(slices.Clone(base), common...), "RAW_PRIMARY="+secret, "RAW_ALIAS="+secret)
	want := runCommand(t, work, direct, args[0], args[1:]...)
	referenceEnv := append(slices.Clone(common), "RAW_PRIMARY="+ref, "RAW_ALIAS="+pinned, "RAW_MISSING=bxref:raw/missing",
		"BX_CLIENT_TOKEN="+enrolled.Token)
	got := run(referenceEnv, append([]string{"run"}, args...)...)
	if want.code != 42 {
		t.Fatal("native comparison failed to validate its input")
	}
	requireCommandResult(t, got, want)
	requireEvents("raw 3")
	want = runCommandTTY(t, work, append(slices.Clone(direct), "BX_DIR="+filepath.Join(root, "peer", ".bx")), args[0], args[1:]...)
	ptyEnv := append(append(slices.Clone(base), referenceEnv...), peer...)
	ptyEnv = append(ptyEnv, "RAW_ALIAS="+ref)
	got = runCommandTTY(t, work, ptyEnv, gw, append([]string{"run"}, args...)...)
	if strings.Contains(got.out+got.err, marker) {
		t.Fatal("raw launch exposed the credential on a terminal")
	}
	requireCommandResult(t, got, want)
	requireEvents("raw 3")

	// A lost response must not trigger an automatic replay.
	loseReply.Store(true)
	fail(1, "could not confirm raw redemption", []string{"RAW_PRIMARY=" + pinned}, target...)
	requireEvents("raw 1")
	forwardTarget := "fixture@" + f.upstream.URL
	providers := []string{"BX_HCLOUD_PROJECT=fixture"}
	mixed := append(slices.Clone(providers), "RAW_PRIMARY="+pinned, "FWD=bxref:token/"+forwardTarget)
	fail(4, "no matching Hetzner grant", []string{"RAW_PRIMARY=" + pinned, "BX_HCLOUD_PROJECT=missing"}, target...)
	requireEvents("mint")
	fakeHCloud := filepath.Join(work, "hcloud")
	writeHCloudOracleFile(t, fakeHCloud, "#!/bin/sh\necho unexpected-hcloud-exec\nexit 99\n", 0o700)
	for _, helpArg := range []string{"--help", "--help=false"} {
		got := run([]string{"RAW_PRIMARY=" + pinned}, "run", fakeHCloud, "server", "ssh", helpArg)
		if got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") ||
			!strings.Contains(got.err, "for help, run plain `hcloud <args>` (no Baxter needed)") {
			t.Fatalf("mixed run with ambiguous Hetzner projects and %s: %d %q", helpArg, got.code, got.err)
		}
	}
	requireEvents()
	fail(4, "no matching forwarding grant", []string{"RAW_PRIMARY=" + pinned, "FWD=bxref:token/fixture@https://other.invalid"}, target...)
	requireEvents("mint")
	fail(2, `service wiring also sets or clears "AWS_CONFIG_FILE"`, append(slices.Clone(providers), "AWS_CONFIG_FILE="+pinned), target...)
	requireEvents()
	fail(4, "raw access denied", append(slices.Clone(mixed), "RAW_MISSING=bxref:raw/missing"), target...)
	requireEvents("mint", "mint", "raw 2")

	delayReply.Store(true)
	fail(1, "could not confirm raw redemption", []string{"RAW_PRIMARY=" + pinned, "FWD=bxref:token/" + forwardTarget}, target...)
	requireEvents("mint", "raw 1")

	badProgram := filepath.Join(work, "not-an-executable-format")
	writeHCloudOracleFile(t, badProgram, "no executable header\n", 0o700)
	withShort := append(slices.Clone(mixed), "RAW_SHORT=bxref:raw/short")
	fail(126, "could not execute program", withShort, badProgram)
	requireEvents("mint", "mint", "raw 2")

	const mixedCommand = `
test "$(printf %s "$RAW_PRIMARY" | sha256sum)" = "$RAW_DIGEST  -" &&
relay="${HCLOUD_ENDPOINT%/hcloud/fixture/v1}" &&
test "${relay#https://127.0.0.1:}" != "$relay" && test "$relay" != "$BX_ORIGIN" &&
test "$HCLOUD_ENDPOINT" = "$relay/hcloud/fixture/v1" &&
test "$AWS_ENDPOINT_URL" = "$relay" && test "$AWS_CONFIG_FILE" = /dev/null &&
test "$AWS_ACCESS_KEY_ID" != ambient && test -r "$AWS_CA_BUNDLE" &&
test "$HETZNER_ENDPOINT" = "$relay/hetzner/fixture/v1" &&
test "${#HCLOUD_TOKEN}" -eq 64 &&
test "${FWD#gwd_}" != "$FWD" && test -r "$FWD_BX_CA_FILE" &&
test "$FWD_BX_URL" = "$relay/fwd/https/$FORWARD_HOST" &&
printf 'mixed launch\n'
`
	got = run(append(slices.Clone(mixed), digest, "AWS_ACCESS_KEY_ID=ambient",
		"FORWARD_HOST="+strings.TrimPrefix(f.upstream.URL, "https://")), "run", "/bin/sh", "-c", mixedCommand)
	requireCommandResult(t, got, commandResult{out: "mixed launch\n"})
	requireEvents("mint", "mint", "raw 1")

	// No use count applies. Reusing the same authorized reference still works.
	must([]string{"RAW_PRIMARY=" + pinned}, "run", "/bin/true")
	requireEvents("raw 1")
	if strings.Contains(f.log.String(), marker) {
		t.Fatal("Baxter logs exposed the raw credential")
	}
	assertNoRunCredentialsOnDisk(t, work, marker, shortValue)
}
