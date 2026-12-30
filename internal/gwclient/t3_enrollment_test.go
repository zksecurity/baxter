package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/errcode"
)

func t3Gateway(t *testing.T, rate int) *testGateway {
	t.Helper()
	g := startTestGateway(t, time.Now().UTC())
	rc := g.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)
	cc := rc.Clients["ci-agent"]
	cc.ExternalSource = "example-t3"
	rc.Clients["ci-agent"] = cc
	rc.AgentIdentity.EnrollRateLimit = rate
	if err := g.svc.Reload(rc); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestT3ExplicitInit(t *testing.T) {
	g := t3Gateway(t, 1)
	dir := t.TempDir()
	initAt := func(dir, thread string) (InitResult, error) {
		env := g.env("")
		return Init(t.Context(), InitOptions{Cwd: dir, Now: g.Now, Getenv: func(k string) string {
			if k == "T3CODE_THREAD_ID" {
				return thread
			}
			return env(k)
		}})
	}
	var remote *RemoteAPIError
	if _, err := initAt(dir, ""); !errors.As(err, &remote) || remote.Code != errcode.ExternalIDRequired || !strings.Contains(err.Error(), "T3CODE_THREAD_ID") {
		t.Fatalf("missing thread: %v", err)
	}
	first, err := initAt(dir, "early")
	if err != nil || first.Outcome != InitEnrolled || first.PrincipalID == "" || g.enrollHits.Load() != 3 {
		t.Fatalf("challenge consumed a rate-limit slot or initialization failed: %v", err)
	}
	if _, err := initAt(t.TempDir(), "other"); !errors.As(err, &remote) || remote.Code != errcode.RateLimited {
		t.Fatalf("the claim did not consume a rate-limit slot: %v", err)
	}
	kept, err := initAt(dir, "other")
	if err != nil || kept.Outcome != InitKept || kept.PrincipalID != first.PrincipalID {
		t.Fatalf("repeated init did not keep the original: %v", err)
	}
	g.Advance(8 * 24 * time.Hour)
	resumed, err := initAt(dir, "")
	if err != nil || resumed.Outcome != InitResumed || resumed.Name != first.Name ||
		resumed.PrincipalID != first.PrincipalID || !resumed.EnrollmentExpiresAt.Equal(first.EnrollmentExpiresAt) ||
		!resumed.NotAfter.After(first.NotAfter) {
		t.Fatalf("resume changed the identity or extended its lifetime: %v", err)
	}
	// Simulate a different workspace that knows the original agent's name
	// and has a valid bootstrap credential, but has its own key.
	g.Advance(time.Hour)
	g.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == enrollproto.RouteEnroll {
			var req enrollproto.EnrollRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			req.Resume = first.Name
			body, _ := json.Marshal(req)
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		next.ServeHTTP(w, r)
	})
	if _, err := initAt(t.TempDir(), "early"); !errors.As(err, &remote) || remote.Status != 403 || remote.Code != errcode.ClientDisabled {
		t.Fatalf("unrelated key could resume by name: %v", err)
	}
}

func TestConversationOfBxSession(t *testing.T) {
	g := t3Gateway(t, 100)
	claim := func(dir, id string) (InitResult, error) {
		env := g.env(dir)
		return Init(t.Context(), InitOptions{Cwd: t.TempDir(), Now: g.Now, Getenv: func(k string) string {
			switch k {
			case EnvConversationID:
				return id
			case "T3CODE_THREAD_ID":
				return "a-thread"
			case EnvDir:
				return dir
			}
			return env(k)
		}})
	}
	if _, err := claim("", "cli-1"); err == nil || !strings.Contains(err.Error(), EnvDir) {
		t.Fatalf("claimed a conversation for the current directory: %v", err)
	}
	state := filepath.Join(t.TempDir(), "state")
	if _, err := claim(state, "cli-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := claim(filepath.Join(t.TempDir(), "state"), "cli-1"); err == nil {
		t.Fatal("two agents for one conversation")
	}
	// The thread of an enclosing T3 session was not used up.
	g.Advance(time.Hour)
	if _, err := claim(filepath.Join(t.TempDir(), "state"), ""); err != nil {
		t.Fatal(err)
	}
}

func TestT3LostFirstReply(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delivered bool
	}{
		{"claim persisted", true},
		{"claim never arrived", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := t3Gateway(t, 100)
			dir := t.TempDir()
			state := filepath.Join(dir, DefaultStateDirName)
			pending := filepath.Join(state, claimFilename)
			var claims atomic.Int32
			var original atomic.Value
			g.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				if r.URL.Path != enrollproto.RouteEnroll {
					next.ServeHTTP(w, r)
					return
				}
				body, err := io.ReadAll(r.Body)
				var req enrollproto.EnrollRequest
				if err != nil || json.Unmarshal(body, &req) != nil {
					t.Error("invalid request")
					w.WriteHeader(400)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				if req.ExternalID != "" && claims.Add(1) == 1 {
					info, err := os.Lstat(pending)
					if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
						t.Error("first claim arrived before saving the private key")
					}
					if _, err := os.Lstat(filepath.Join(state, currentFilename)); !errors.Is(err, os.ErrNotExist) {
						t.Error("pending key was published as an active generation")
					}
					if tc.delivered {
						recorder := httptest.NewRecorder()
						next.ServeHTTP(recorder, r)
						var resp enrollproto.EnrollResponse
						if recorder.Code != 200 || json.Unmarshal(recorder.Body.Bytes(), &resp) != nil {
							t.Error("initial claim failed")
						}
						original.Store(resp.PrincipalID)
					}
					// The gateway reply ends before the client receives its name.
					io.WriteString(w, `{"name":`)
					return
				}
				next.ServeHTTP(w, r)
			})
			env := g.env("")
			id := "early"
			opts := InitOptions{Cwd: dir, Now: g.Now, Getenv: func(k string) string {
				if k == "T3CODE_THREAD_ID" {
					return id
				}
				return env(k)
			}}
			if _, err := Init(t.Context(), opts); !errors.Is(err, ErrInvalidResponse) || claims.Load() != 1 {
				t.Fatalf("uncertain claim was replayed or returned the wrong error: %v", err)
			}
			id = "different"
			if _, err := Init(t.Context(), opts); err == nil || claims.Load() != 1 {
				t.Fatal("moved the saved key to another thread")
			}
			id = "early"
			g.Advance(time.Second)
			got, err := Init(t.Context(), opts)
			if err != nil || got.PrincipalID == "" || tc.delivered && got.PrincipalID != original.Load() {
				t.Fatalf("did not complete the original enrollment: %v", err)
			}
			if _, err := os.Lstat(pending); !errors.Is(err, os.ErrNotExist) {
				t.Error("pending key retained after successful publication")
			}
			if again, err := Init(t.Context(), opts); err != nil || again.Outcome != InitKept || again.PrincipalID != got.PrincipalID {
				t.Fatalf("recovered workspace unusable: %v", err)
			}
		})
	}
}

func (g *testGateway) t3Options(dir string) InitOptions {
	env := g.env("")
	return InitOptions{Cwd: dir, Now: g.Now, Getenv: func(k string) string {
		if k == "T3CODE_THREAD_ID" {
			return "test-thread"
		}
		return env(k)
	}}
}

// Model two different T3 worktrees with only the root's state directory
// mounted into each. The delegated task ID isn't a valid Baxter claim.
func (g *testGateway) t3Worktree(cwd, state, current, root string) InitOptions {
	env := g.env(state)
	return InitOptions{Cwd: cwd, Now: g.Now, Getenv: func(k string) string {
		switch k {
		case "T3CODE_THREAD_ID":
			return current
		case EnvT3RootThreadID:
			return root
		}
		return env(k)
	}}
}

func TestT3SubagentEnrollment(t *testing.T) {
	g := t3Gateway(t, 100)
	const parent = "parent"
	child := "thread:delegated-task:command%3A" + strings.Repeat("a", 120)
	state := filepath.Join(t.TempDir(), "state")
	// No thread ID on the challenge, only the parent's on the actual claim.
	g.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == enrollproto.RouteEnroll {
			var req enrollproto.EnrollRequest
			body, err := io.ReadAll(r.Body)
			if err != nil || json.Unmarshal(body, &req) != nil || req.ExternalID != "" && req.ExternalID != parent {
				t.Error("unexpected T3 enrollment claim")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		next.ServeHTTP(w, r)
	})
	initAt := func(state, current, root string) (InitResult, error) {
		return Init(t.Context(), g.t3Worktree(t.TempDir(), state, current, root))
	}
	if _, err := initAt("", child, parent); err == nil || !strings.Contains(err.Error(), EnvDir) || g.enrollHits.Load() != 0 {
		t.Fatal("attempted to enroll a parent in a private worktree", err)
	}
	first, err := initAt(state, child, parent)
	if err != nil || first.Outcome != InitEnrolled || first.PrincipalID == "" {
		t.Fatal("subagent could not claim the parent", err)
	}
	for _, current := range []string{parent, "sibling", child} {
		next, err := initAt(state, current, parent)
		if err != nil || next.Outcome != InitKept || next.PrincipalID != first.PrincipalID || next.Name != first.Name {
			t.Fatal("different identity in another worktree", err)
		}
	}
	if g.enrollHits.Load() != 2 {
		t.Fatal("subagents started extra enrollments")
	}
	// Knowing the resolved root still grants no access to its identity.
	var remote *RemoteAPIError
	if _, err := initAt(filepath.Join(t.TempDir(), "state"), "unrelated", parent); !errors.As(err, &remote) || remote.Code != errcode.ExternalIDBound {
		t.Fatal("a different key could take over the parent", err)
	}
}

func TestT3DurabilityBeforeClaim(t *testing.T) {
	g := t3Gateway(t, 100)
	opts := g.t3Options(t.TempDir())
	sync := fsyncParentDirFunc
	t.Cleanup(func() { fsyncParentDirFunc = sync })
	fsyncParentDirFunc = func(int) error { return syscall.EIO }
	for range 2 {
		if _, err := Init(t.Context(), opts); !errors.Is(err, syscall.EIO) {
			t.Fatalf("ignored parent sync failure: %v", err)
		}
		if g.enrollHits.Load() != 1 {
			t.Fatal("sent a claim before syncing the workspace")
		}
	}
	fsyncParentDirFunc = sync
	if _, err := Init(t.Context(), opts); err != nil || g.enrollHits.Load() != 2 {
		t.Fatal("failed to complete the claim after a successful sync", err)
	}
}

func TestT3ConcurrentFirstClaim(t *testing.T) {
	g := t3Gateway(t, 100)
	state := filepath.Join(t.TempDir(), "state")
	type result struct {
		InitResult
		err error
	}
	const attempts = 8
	out := make(chan result, attempts)
	for i := range attempts {
		current := "parent"
		if i > 0 {
			current = "thread:delegated-task:command%3A" + strings.Repeat("a", i)
		}
		opts := g.t3Worktree(t.TempDir(), state, current, "parent")
		go func() {
			r, e := Init(t.Context(), opts)
			out <- result{r, e}
		}()
	}
	var principal string
	enrolled := 0
	for range attempts {
		got := <-out
		if got.err != nil || got.PrincipalID == "" || principal != "" && got.PrincipalID != principal {
			t.Error("concurrent init did not adopt the same agent", got.err)
		}
		principal = got.PrincipalID
		if got.Outcome == InitEnrolled {
			enrolled++
		}
	}
	if enrolled != 1 || g.enrollHits.Load() != 2 {
		t.Fatalf("got %d enrollments in %d requests", enrolled, g.enrollHits.Load())
	}
}

func TestT3CleanPublishedKey(t *testing.T) {
	g := t3Gateway(t, 100)
	opts := g.t3Options(t.TempDir())
	pending := filepath.Join(opts.Cwd, DefaultStateDirName, claimFilename)
	unlink := unlinkatFunc
	t.Cleanup(func() { unlinkatFunc = unlink })
	unlinkatFunc = func(fd int, name string, flags int) error {
		if name == claimFilename {
			return syscall.EIO
		}
		return unlink(fd, name, flags)
	}
	first, err := Init(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(pending); err != nil {
		t.Fatal("expected interrupted cleanup")
	}
	unlinkatFunc = unlink
	if got, err := Init(t.Context(), opts); err != nil || got.PrincipalID != first.PrincipalID || got.Outcome != InitKept {
		t.Fatal("failed to reuse the complete enrollment", err)
	}
	if _, err := os.Lstat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending key retained after successful recovery")
	}
}

func TestT3EnableOnExistingWorkspace(t *testing.T) {
	g := startTestGateway(t, time.Now().UTC())
	opts := g.t3Options(t.TempDir())
	first, err := Init(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	g.Advance(8 * 24 * time.Hour)
	rc := g.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)
	cc := rc.Clients["ci-agent"]
	cc.ExternalSource = "example-t3"
	rc.Clients["ci-agent"] = cc
	if err := g.svc.Reload(rc); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	g.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == enrollproto.RouteEnroll && calls.Add(1) == 2 {
			if _, err := os.Lstat(filepath.Join(first.WorkspacePath, claimFilename)); err != nil {
				t.Error("replacement key was not durable before the claim")
			}
			w.WriteHeader(503)
			return
		}
		next.ServeHTTP(w, r)
	})
	if _, err := Init(t.Context(), opts); err == nil {
		t.Fatal("unexpected success")
	}
	data, err := os.ReadFile(filepath.Join(first.WorkspacePath, currentFilename))
	if err != nil || strings.TrimSpace(string(data)) != first.Generation {
		t.Fatal("attempt to bind lost the original enrollment")
	}
	got, err := Init(t.Context(), opts)
	if err != nil || got.PrincipalID == first.PrincipalID || got.Outcome != InitReplaced || calls.Load() != 3 {
		t.Fatal("did not finish the pending replacement", err)
	}
}

// Kill the first subagent after the gateway commits the claim but before
// the response is sent. The parent only has the shared on-disk key.
func TestT3ProcessInterrupted(t *testing.T) {
	const child = "BAXTER_TEST_INTERRUPTED_CLAIM"
	if os.Getenv(child) != "" {
		var values map[string]string
		if err := json.NewDecoder(os.Stdin).Decode(&values); err != nil {
			t.Fatal(err)
		}
		_, err := Init(t.Context(), InitOptions{Getenv: makeMapGetenv(values)})
		t.Fatalf("client received a response before interruption: %v", err)
	}
	g := t3Gateway(t, 100)
	state := filepath.Join(t.TempDir(), "state")
	opts := g.t3Worktree(t.TempDir(), state, "parent", "parent")
	subagent := g.t3Worktree(t.TempDir(), state, "thread:delegated-task:command%3Achild", "parent")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestT3ProcessInterrupted$")
	cmd.Dir, cmd.Env = subagent.Cwd, []string{child + "=1"}
	// Pass only synthetic gateway settings through a private pipe.
	settings := map[string]string{}
	for _, k := range []string{EnvOrigin, EnvServerCert, EnvClientToken, EnvDir, EnvT3RootThreadID, "T3CODE_THREAD_ID"} {
		settings[k] = subagent.Getenv(k)
	}
	input, _ := json.Marshal(settings)
	cmd.Stdin = bytes.NewReader(input)
	started := make(chan struct{})
	var original atomic.Value
	var requests atomic.Int32
	g.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path != enrollproto.RouteEnroll || requests.Add(1) != 2 {
			next.ServeHTTP(w, r)
			return
		}
		out := httptest.NewRecorder()
		next.ServeHTTP(out, r)
		var result enrollproto.EnrollResponse
		if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &result) != nil || result.PrincipalID == "" {
			t.Error("initial claim did not reach durable registration")
			w.WriteHeader(500)
			return
		}
		original.Store(result.PrincipalID)
		<-started
		if err := cmd.Process.Kill(); err != nil {
			t.Error(err)
		}
	})
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	close(started)
	if err := cmd.Wait(); err == nil || ctx.Err() != nil || original.Load() == nil {
		t.Fatal("did not interrupt the client at the intended point", err)
	}
	g.Advance(time.Second)
	session, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: opts.Cwd, Getenv: opts.Getenv, Now: g.Now, Mode: CallModeControl, Notices: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	got, err := Init(t.Context(), opts)
	if err != nil || got.Outcome != InitKept || got.PrincipalID != original.Load() {
		t.Fatal("first command after interruption lost the original agent", err)
	}
}

func TestUnconfiguredGatewayDoesNotReceiveT3Identifier(t *testing.T) {
	g := startTestGateway(t, time.Now().UTC())
	g.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == enrollproto.RouteEnroll {
			body, err := io.ReadAll(r.Body)
			if err != nil || bytes.Contains(body, []byte("external_id")) || bytes.Contains(body, []byte("private-thread")) ||
				bytes.Contains(body, []byte("private-root")) {
				t.Error("thread data in ordinary enrollment")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		next.ServeHTTP(w, r)
	})
	got, err := Init(t.Context(), g.t3Worktree(t.TempDir(), filepath.Join(t.TempDir(), "state"), "private-thread", "private-root"))
	if err != nil || got.Outcome != InitEnrolled || g.enrollHits.Load() != 1 {
		t.Fatalf("ordinary enrollment failed: %v", err)
	}
}

// No real session environment or files are used. The existing HTTP/3 gateway
// fixture supplies only synthetic enrollment data.
func TestT3FirstUse(t *testing.T) {
	g := startTestGateway(t, time.Now().UTC())
	rc := g.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)
	cc := rc.Clients["ci-agent"]
	cc.ExternalSource = "example-t3"
	rc.Clients["ci-agent"] = cc
	if err := g.svc.Reload(rc); err != nil {
		t.Fatal(err)
	}
	type observed struct{ source, id, principal string }
	g.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path != "/test-bound" {
			next.ServeHTTP(w, r)
			return
		}
		p, err := g.svc.AuthenticateRequest(r)
		if err != nil {
			w.WriteHeader(err.Status)
			return
		}
		w.Header().Set("Source", p.ExternalSource())
		w.Header().Set("Identifier", p.ExternalID())
		w.Header().Set("Principal", p.ID())
		w.WriteHeader(200)
	})
	session := func(dir, thread string, bootstrap bool) (*GatewaySession, error) {
		env := g.envNoToken("")
		if bootstrap {
			env = g.env("")
		}
		return OpenGatewaySession(t.Context(), SessionOptions{Cwd: dir, Now: g.Now, Mode: CallModeControl, Getenv: func(k string) string {
			if k == "T3CODE_THREAD_ID" {
				return thread
			}
			return env(k)
		}})
	}
	lookup := func(t *testing.T, s *GatewaySession) observed {
		t.Helper()
		defer s.Close()
		res, e := s.HTTPClient.Get(g.origin + "/test-bound")
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("status %d", res.StatusCode)
		}
		return observed{res.Header.Get("Source"), res.Header.Get("Identifier"), res.Header.Get("Principal")}
	}
	dir := t.TempDir()
	const a = "thread-a"
	const b = "thread-b"
	var first observed
	t.Run("no startup request and automatic binding at first use", func(t *testing.T) {
		if g.requestHits.Load() != 0 {
			t.Fatal("eager enrollment")
		}
		s, err := session(dir, a, true)
		if err != nil {
			t.Fatal(err)
		}
		first = lookup(t, s)
		if first.source != "example-t3" || first.id != a || first.principal == "" || g.enrollHits.Load() != 2 {
			t.Fatal("missing initial association")
		}
	})
	if t.Failed() {
		return
	}
	t.Run("changing the environment after enrollment does not redirect a request", func(t *testing.T) {
		s, err := session(dir, b, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := lookup(t, s); got != first {
			t.Fatal("changed binding")
		}
	})
	t.Run("certificate renewal keeps the original association", func(t *testing.T) {
		g.Advance(16 * time.Minute)
		s, e := session(dir, b, false)
		if e != nil {
			t.Fatal(e)
		}
		if !s.Renewed || lookup(t, s) != first {
			t.Fatal("identity or binding changed at renewal")
		}
	})
	t.Run("a second workspace cannot take an existing claim", func(t *testing.T) {
		g.Advance(time.Second)
		s, e := session(t.TempDir(), a, true)
		if s != nil {
			s.Close()
		}
		var remote *RemoteAPIError
		if !errors.As(e, &remote) || remote.Status != 409 || remote.Code != errcode.ExternalIDBound || !strings.Contains(e.Error(), "original workspace") {
			t.Fatalf("expected duplicate conflict, got %v", e)
		}
	})
	t.Run("missing thread on a client requiring a binding fails", func(t *testing.T) {
		g.Advance(time.Second)
		s, e := session(t.TempDir(), "", true)
		if s != nil {
			s.Close()
		}
		var remote *RemoteAPIError
		if !errors.As(e, &remote) || remote.Status != 400 {
			t.Fatalf("missing identifier was not refused: %v", e)
		}
	})
	t.Run("first claimant can choose an unused ID", func(t *testing.T) {
		g.Advance(time.Second)
		s, e := session(t.TempDir(), b, true)
		if e != nil {
			t.Fatal(e)
		}
		got := lookup(t, s)
		if got.id != b || got.principal == first.principal {
			t.Fatal("unexpected first claim")
		}
		g.Advance(time.Second)
		s, e = session(t.TempDir(), b, true)
		if s != nil {
			s.Close()
		}
		var remote *RemoteAPIError
		if !errors.As(e, &remote) || remote.Status != 409 {
			t.Fatalf("expected first claim to block the correct applicant, got %v", e)
		}
	})
	t.Run("renewed certificate outlives the original reservation", func(t *testing.T) {
		g.Advance(7*24*time.Hour - 15*time.Minute)
		s, e := session(t.TempDir(), a, true)
		if s != nil {
			s.Close()
		}
		var remote *RemoteAPIError
		if !errors.As(e, &remote) || remote.Code != errcode.ExternalIDBound {
			t.Fatalf("renewal did not protect the claim: %v", e)
		}
	})
	t.Run("expired certificate resumes the same principal after rotation", func(t *testing.T) {
		g.Advance(16 * time.Minute)
		if other, err := session(t.TempDir(), a, true); err == nil {
			other.Close()
			t.Fatal("new key took an expired thread")
		}
		// The stored binding wins over another thread ID in the environment.
		s, e := session(dir, b, true)
		if e != nil {
			t.Fatal(e)
		}
		got := lookup(t, s)
		if got != first {
			t.Fatal("incorrect replacement")
		}
	})
	t.Run("changing the configured source disables the old enrollment", func(t *testing.T) {
		g.Advance(time.Second)
		cc.ExternalSource = "another-t3"
		rc.Clients["ci-agent"] = cc
		if err := g.svc.Reload(rc); err != nil {
			t.Fatal(err)
		}
		s, e := session(dir, a, false)
		if e == nil {
			defer s.Close()
			r, err := s.HTTPClient.Get(g.origin + "/test-bound")
			if err == nil {
				defer r.Body.Close()
				if r.StatusCode == 200 {
					t.Fatal("read an enrollment under a different source")
				}
			}
		}
	})
	t.Run("age limit still applies", func(t *testing.T) {
		g.Advance(24 * 24 * time.Hour)
		cc.ExternalSource = "example-t3"
		rc.Clients["ci-agent"] = cc
		if err := g.svc.Reload(rc); err != nil {
			t.Fatal(err)
		}
		for _, d := range []string{dir, t.TempDir()} {
			if s, err := session(d, a, true); err == nil {
				s.Close()
				t.Fatal("age limit bypassed")
			}
		}
	})
}
