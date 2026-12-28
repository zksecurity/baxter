package sshgw

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/grants"
)

type deadlineAuthority struct {
	Authority
	until time.Time
}

func (a *deadlineAuthority) AuthorizeSession(ctx context.Context, _ string, _ grants.Pair) (*credservice.AuthorizationResult, error) {
	a.until, _ = ctx.Deadline()
	return nil, credservice.ErrPolicyUnavailable
}

func TestBoxPolicyDeadline(t *testing.T) {
	a := &deadlineAuthority{}
	bc := boxConn{srv: &Server{svc: a}, ctx: t.Context()}
	for _, tc := range []struct {
		initial bool
		budget  time.Duration
	}{{true, enrollproto.PolicyResponseTimeout}, {false, 15 * time.Second}} {
		start := time.Now()
		_, _ = bc.checkGrant("exec", tc.initial)
		if a.until.Before(start.Add(tc.budget)) || a.until.After(time.Now().Add(tc.budget)) {
			t.Fatalf("initial=%t: access check had %s to finish", tc.initial, a.until.Sub(start))
		}
	}
}

func TestSSHAuthorizationRefusalsAreTyped(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"auto decide rate limit", &credservice.AutoDecideRateLimitError{RetryAfter: 15 * time.Second}, "Baxter: Automatic decider is rate limited, retry after 15 s."},
		{"max sessions", credservice.ErrActiveIdentityLimit, "Baxter: this client has too many active identities"},
		{"config changed", credservice.ErrConfigChanged, "Baxter: configuration changed; retry"},
		{"policy unavailable", credservice.ErrPolicyUnavailable, credservice.PolicyUnavailableMessage},
		{"interrupted", context.DeadlineExceeded, "Baxter: access check interrupted; retry"},
		{"missing grant", &credservice.MissingGrantError{}, "Baxter: access denied for "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := sshBoxPair("build", "alice", "exec")
			msg := authFailureStderr(tc.err, pair)
			if !strings.HasPrefix(msg, tc.want) {
				t.Fatalf("stderr %q, want prefix %q", msg, tc.want)
			}
			if tc.name != "missing grant" && strings.Contains(msg, "bx add") {
				t.Fatalf("unrelated grant request: %q", msg)
			}
		})
	}
}
