package gitgw

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/sshgw"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

// checkedAuth reports each check that starts on checked, if there is room.
type checkedAuth struct {
	Authorizer
	checked chan struct{}
}

func (a checkedAuth) report() {
	select {
	case a.checked <- struct{}{}:
	default:
	}
}

func (a checkedAuth) AuthorizeSession(ctx context.Context, id string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	a.report()
	return a.Authorizer.AuthorizeSession(ctx, id, pair)
}

func (a checkedAuth) AuthorizeGitPush(ctx context.Context, id, owner, repo string, refs ...grants.Target) (*credservice.AuthorizationResult, error) {
	a.report()
	return a.Authorizer.AuthorizeGitPush(ctx, id, owner, repo, refs...)
}

// A running operation is checked while GitHub does not answer. It goes on, and
// still ends as soon as its grant or session is revoked.
func TestRevokeEndsGitWhileGitHubIsSlow(t *testing.T) {
	repo := concOwner + "/" + concRepo
	for _, tc := range []struct{ name, command, permission, target string }{
		{"fetch", "git-upload-pack", "github:contents:read", repo},
		{"push", "git-receive-pack", "github:contents:write", repo + "@topic"},
	} {
		for _, revoke := range []string{"grant", "session"} {
			t.Run(tc.name+"/"+revoke, func(t *testing.T) {
				cfg := &config.Config{
					Instance:         "git-slow-lookup",
					Lifetimes:        config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
					CredentialGroups: map[string][]string{"git": {tc.permission + " " + tc.target}},
					Access: map[string]*config.AccessEntry{
						config.BuiltinPermRevoke:   {Principals: []string{"user:approver"}},
						config.BuiltinPermSessions: {Principals: []string{"user:approver"}},
						"git":                      {None: true},
					},
				}
				var slow atomic.Bool
				resolve := func(ctx context.Context, slug string) (int64, error) {
					if slow.Load() {
						<-ctx.Done()
						return 0, ctx.Err()
					}
					return githubrepo.Resolve(ctx, slug)
				}
				mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(resolve))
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

				auth := checkedAuth{mgr, make(chan struct{})}
				e := newConcEnvWithAuthorizer(t, auth, func(c *Config) {
					c.RecheckInterval = 20 * time.Millisecond
					c.DialTimeout = time.Minute
				})
				server, client := net.Pipe()
				defer client.Close()
				ctx, cancel := context.WithCancel(t.Context())
				returned := make(chan struct{})
				go func() {
					defer close(returned)
					e.h.HandleExec(ctx, sshgw.GitExecRequest{
						SessionID: grant.SessionID, Command: tc.command + " '" + repo + ".git'",
						Channel: &frameChannel{conn: server}, Transport: server,
					})
				}()
				defer func() { cancel(); <-returned }()
				advertised, dropped := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(dropped)
					for seen := false; ; {
						typ, _, err := readFrame(client)
						if err != nil {
							return
						}
						if typ == frameStdout && !seen {
							seen = true
							close(advertised)
						}
					}
				}()
				waitOrFatal(t, advertised, "ref advertisement")

				slow.Store(true)
				// The first check can have begun before GitHub became slow.
				for range 3 {
					select {
					case <-auth.checked:
					case <-dropped:
						t.Fatal("the operation ended while its grant was live")
					case <-time.After(5 * time.Second):
						t.Fatal("a check waits for GitHub")
					}
				}
				if revoke == "grant" {
					err = mgr.RevokeGrant(t.Context(), grant.SessionID, grant.GrantID, "approver", nil)
				} else {
					err = mgr.RevokeSession(t.Context(), grant.SessionID, "approver", nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				select {
				case <-dropped:
				case <-time.After(5 * time.Second):
					t.Fatal("the operation went on after the revoke")
				}
			})
		}
	}
}

// The end of an expired grant can be seen before the watcher's own timer. The
// operation goes on under another grant either way.
func TestWatchFollowsAnotherGrantAfterExpiry(t *testing.T) {
	for range 20 { // select picks one of the two at random
		synctest.Test(t, func(t *testing.T) {
			a := &timingAuth{start: time.Now(), reply: func(int) (*credservice.AuthorizationResult, error) {
				return timingResult(time.Now().Add(time.Hour), nil), nil
			}}
			expired := make(chan struct{})
			close(expired)
			w := startWatch(a, time.Hour, timingResult(a.start, expired), nil)
			synctest.Wait()
			if w.cancelled.Load() || len(a.callTimes()) != 1 {
				t.Errorf("cancelled = %v after %d checks, want to go on after one", w.cancelled.Load(), len(a.callTimes()))
			}
			close(w.stop)
			<-w.returned
		})
	}
}
