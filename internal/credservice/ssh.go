package credservice

import (
	"context"
	"crypto/tls"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
)

// SSHSession pins the authority generation for one live operation. The
// transport must stop using it on cancellation and release it on return.
type SSHSession struct {
	AgentID   string
	Context   context.Context
	SessionID string
	Client    string
	Close     func()
}

// streamStart carries the identity that opened a stream to its first
// authorization. A key retired before then must not start the operation. Once
// started, the operation survives key rotation.
type streamStart struct {
	identity Identity
	started  bool // guarded by identity.core.mu
}

type streamStartKey struct{}

func (c *memoryCore) checkStreamStartLocked(ctx context.Context, now time.Time) error {
	start, _ := ctx.Value(streamStartKey{}).(*streamStart)
	if start == nil || start.started {
		return nil
	}
	return c.checkIdentityLocked(start.identity, now)
}

// markStreamStarted checks the key again: an authorization can release the
// lock while it waits for a decider.
func (c *memoryCore) markStreamStarted(ctx context.Context) error {
	start, _ := ctx.Value(streamStartKey{}).(*streamStart)
	if start == nil {
		return nil
	}
	c.mu.Lock()
	defer c.unlock()
	if err := c.checkStreamStartLocked(ctx, c.now().UTC()); err != nil {
		return err
	}
	start.started = true
	return nil
}

// OpenSSH uses the same enrollment and version checks as the HTTP API.
// Neither the client nor the open frame can supply a session identifier.
func (m *Manager) OpenSSH(ctx context.Context, state *tls.ConnectionState, version string) (*SSHSession, error) {
	ctx = gwcompat.MarkVersion(ctx, "bx/"+version)
	i, _, err := m.admitTLS(ctx, state, false, false)
	if err != nil {
		return nil, err
	}
	return i.openStream(ctx)
}

func (i Identity) openStream(ctx context.Context) (*SSHSession, error) {
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	c := i.core
	if c == nil {
		return nil, ErrInvalidSession
	}
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.checkIdentityLocked(i, now); err != nil {
		return nil, err
	}
	s, err := c.streamSlotLocked(i, now)
	if err != nil {
		return nil, err
	}
	s.streams++
	s.lastUsedAt.record(now)
	// Renewing an identity on a different connection must never extend
	// this connection past the certificate it actually presented.
	until := earliestDeadline(s.deadline, i.principal().NotAfter())
	live, cancel := context.WithTimeout(ctx, until.Sub(now))
	live = context.WithValue(live, streamStartKey{}, &streamStart{identity: i})
	stop := context.AfterFunc(s.ctx, cancel)
	return &SSHSession{
		Context: live, SessionID: s.id, Client: s.client, AgentID: s.principal.Name(),
		Close: sync.OnceFunc(func() {
			stop()
			cancel()
			c.mu.Lock()
			defer c.unlock()
			s.streams--
			if c.active[i.ID()] == s {
				c.pruneSessionLocked(s, c.now().UTC())
			}
		}),
	}, nil
}

func (c *memoryCore) streamSlotLocked(i Identity, now time.Time) (*sessionState, error) {
	if s := c.active[i.ID()]; s != nil && c.pruneSessionLocked(s, now) {
		return s, nil
	}
	return c.startSlotLocked(i, now, slotForStream)
}

func (c *memoryCore) BoxCredentials(box, account string) (*sshpolicy.BoxCredentials, error) {
	c.mu.Lock()
	defer c.unlock()
	return sshpolicy.LookupBoxCredentials(c.cfg.Boxes, box, account)
}
