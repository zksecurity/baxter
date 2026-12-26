package gitgw

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/sshgw"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

// heldWatchAuth gives out results whose Done channel never closes: the
// goroutine that watches it does not learn of a revoke.
type heldWatchAuth struct{ Authorizer }

func (a heldWatchAuth) hold(res *credservice.AuthorizationResult, err error) (*credservice.AuthorizationResult, error) {
	if err != nil {
		return nil, err
	}
	held := *res
	held.Done = make(chan struct{})
	return &held, nil
}

func (a heldWatchAuth) AuthorizeSession(ctx context.Context, id string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	return a.hold(a.Authorizer.AuthorizeSession(ctx, id, pair))
}

func (a heldWatchAuth) AuthorizeGitPush(ctx context.Context, id, owner, repo string, refs ...grants.Target) (*credservice.AuthorizationResult, error) {
	return a.hold(a.Authorizer.AuthorizeGitPush(ctx, id, owner, repo, refs...))
}

// The grant is revoked after its last check, while Baxter connects to GitHub.
func TestRevokeBeforeSendStopsGit(t *testing.T) {
	repo := concOwner + "/" + concRepo
	for _, tc := range []struct{ command, permission, target string }{
		{"git-upload-pack", "github:contents:read", repo},
		{"git-receive-pack", "github:contents:write", repo + "@topic"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			cfg := &config.Config{
				Instance:         "git-revoke-before-send",
				Lifetimes:        config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
				CredentialGroups: map[string][]string{"git": {tc.permission + " " + tc.target}},
				Access: map[string]*config.AccessEntry{
					config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
					"git":                    {None: true},
				},
			}
			mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mgr.Close() })
			request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
			identity, err := mgr.Admit(request)
			if err != nil {
				t.Fatal(err)
			}
			grant, err := mgr.RequestAccess(t.Context(), credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
				{Permission: tc.permission, Target: tc.target, Lifetime: "1h"},
			}})
			if err != nil || !grant.GrantedImmediately {
				t.Fatalf("grant: %+v, %v", grant, err)
			}

			e := newConcEnvWithAuthorizer(t, heldWatchAuth{mgr})
			dials := 0
			e.h.dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				dials++
				if err := mgr.RevokeGrant(t.Context(), grant.SessionID, grant.GrantID, "approver", nil); err != nil {
					t.Errorf("revoke: %v", err)
				}
				if ctx.Err() == nil {
					t.Error("the revoke returned before the connection attempt was cancelled")
				}
				// A dialer that has already connected does not look at ctx.
				return new(net.Dialer).DialContext(context.WithoutCancel(ctx), network, addr)
			}
			server, client := net.Pipe()
			returned := make(chan struct{})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			go func() {
				defer close(returned)
				e.h.HandleExec(ctx, sshgw.GitExecRequest{
					SessionID: grant.SessionID, Command: tc.command + " '" + repo + ".git'",
					Channel: &frameChannel{conn: server}, Transport: server,
				})
			}()
			// Without the check, git starts and answers here.
			for {
				typ, _, err := readFrame(client)
				if err != nil {
					break
				}
				if typ == frameStdout {
					t.Error("git started after the revoke had returned")
					break
				}
			}
			_ = client.Close()
			<-returned
			if started := e.up.uploadPacks.Load() + e.up.receivePacks.Load(); dials != 1 || started != 0 {
				t.Fatalf("%d connections, %d git commands; want no command after the revoke", dials, started)
			}
		})
	}
}
