package sshgw_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/sshgw"
	"github.com/zksecurity/baxter/internal/sshwire"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/quictest"
)

type echoGit struct{ starts chan sshgw.GitExecRequest }

func (g echoGit) HandleExec(ctx context.Context, r sshgw.GitExecRequest) {
	g.starts <- r
	_, _ = io.Copy(r.Channel, r.Channel)
	_ = r.Channel.CloseWrite()
	_, _ = sshwire.SendExitStatus(r.Channel, sshwire.ExitOK)
}

func TestQUICRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	env := newConcEnv(t)
	svc := env.svc
	peer, _, cert := enrolled.ClientCertificate(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := svc.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	sessionID := grantBox(t, svc, identity, "exec")
	git := echoGit{make(chan sshgw.GitExecRequest, 4)}
	relay, err := sshgw.NewRelay(sshgw.Config{GitHandler: git}, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	start := quictest.SSH(t, svc.AgentTLSOptions(), relay.ServeQUIC)
	dial := func(open sshwire.Open, key *tls.Certificate) *sshwire.Client {
		t.Helper()
		ch, err := start(ctx, key, open)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ch.Close() })
		return ch
	}
	exec := sshwire.Open{Operation: "exec", Box: concBox, Account: concAccount, Command: "cat"}
	sftp := sshwire.Open{Operation: "sftp", Box: concBox, Account: concAccount}
	fetch := sshwire.Open{Operation: "git", Command: "git-upload-pack 'acme/repo.git'", GitProtocol: "version=2"}
	denied := func(open sshwire.Open, key *tls.Certificate, why string) {
		t.Helper()
		ch := dial(open, key)
		defer ch.Close()
		var stderr bytes.Buffer
		result, err := ch.Receive(nil, &stderr, nil)
		if err != nil || !bytes.Equal(result.Payload, sshwire.ExitStatusPayload(sshwire.ExitError)) || !strings.Contains(stderr.String(), why) {
			t.Fatalf("denied %s: %v, %q, %v", open.Operation, result, stderr.String(), err)
		}
	}
	_, _, other := enrolled.ClientCertificate(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	denied(exec, &other, "ssh:"+concBox+":"+concAccount+":exec")
	sftpPair := sshPairForTest()
	sftpPair.Permission = "ssh:" + concBox + ":" + concAccount + ":sftp"
	if _, err := svc.AuthorizeSession(ctx, sessionID, sftpPair); !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("sftp check: %v", err)
	}
	denied(sftp, &cert, ":sftp")
	for _, invalid := range []sshwire.Open{
		{Operation: "git", Command: fetch.Command, Box: concBox},
		{Operation: "git", Command: fetch.Command, PTY: []byte("xterm")},
		{Operation: "git", Command: fetch.Command, GitProtocol: "PATH=/tmp"},
		{Operation: "shell"}, {Operation: "sftp"}, {Operation: "direct-tcpip"},
	} {
		denied(invalid, &cert, "invalid SSH session")
	}
	for _, open := range []sshwire.Open{exec, fetch} {
		ch := dial(open, &cert)
		payload := bytes.Repeat([]byte{0, 255, 'a', 'b'}, 64000)
		go func() { _, _ = ch.Data.Write(payload); _ = ch.Data.Close() }()
		var out, diagnostic bytes.Buffer
		started := false
		res, err := ch.Receive(&out, &diagnostic, func() error { started = true; return nil })
		_ = ch.Close()
		if err != nil || !bytes.Equal(res.Payload, sshwire.ExitStatusPayload(0)) || !bytes.Equal(out.Bytes(), payload) || started != (open.Operation == "exec") {
			t.Fatalf("%s: started=%v, got %d bytes, %v, %s, %v", open.Operation, started, out.Len(), res, diagnostic.String(), err)
		}
	}
	if len(git.starts) != 1 {
		t.Fatal("unexpected Git dispatch count")
	}
	if req := <-git.starts; req.SessionID != sessionID || req.Command != fetch.Command || req.GitProtocol != fetch.GitProtocol {
		t.Fatal("lost Git authority or command")
	}
	grantBox(t, svc, identity, "sftp")
	exec.Command = "block"
	for _, open := range []sshwire.Open{exec, sftp} {
		ch := dial(open, &cert)
		started, ended := make(chan struct{}), make(chan error, 1)
		go func() {
			_, err := ch.Receive(nil, nil, func() error { close(started); return nil })
			ended <- err
		}()
		select {
		case <-started:
		case err := <-ended:
			t.Fatalf("%s ended before acknowledgement: %v", open.Operation, err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		env.target.waitBlockStarts(t, 1)
		pair := sshPairForTest()
		pair.Permission = "ssh:" + concBox + ":" + concAccount + ":" + open.Operation
		auth, err := svc.AuthorizeSession(credservice.WithCommand(ctx, open.Command), sessionID, pair)
		if err != nil {
			t.Fatal(err)
		}
		if err = svc.RevokeGrant(ctx, sessionID, auth.GrantID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-ended:
			if err == nil {
				t.Fatalf("%s grant revocation reported success", open.Operation)
			}
		case <-time.After(concBoundary):
			t.Fatalf("revoking %s did not interrupt the stream", open.Operation)
		}
		_ = ch.Close()
	}
}

type pausedStart struct {
	*credservice.Manager
	beforeStart func()
}

func (p *pausedStart) AuthorizeSession(ctx context.Context, session string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	p.beforeStart()
	return p.Manager.AuthorizeSession(ctx, session, pair)
}

func TestQUICRetiredKeyStartsNoCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	env := newConcEnv(t)
	peer, _, cert := enrolled.ClientCertificate(t, env.svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := env.svc.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantBox(t, env.svc, identity, "exec")

	key, csr := enrolled.CSR(t)
	body, err := json.Marshal(enrollproto.RenewRequest{CSR: csr})
	if err != nil {
		t.Fatal(err)
	}
	renew := httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteRenew, bytes.NewReader(body))
	renew.TLS = peer.TLS
	out := httptest.NewRecorder()
	env.svc.AgentHandler().ServeHTTP(out, renew)
	var renewed enrollproto.RenewResponse
	if err := json.Unmarshal(out.Body.Bytes(), &renewed); err != nil || !renewed.Renewed {
		t.Fatalf("renewal returned %d, %v", out.Code, err)
	}
	leaf := enrolled.Certificate(t, renewed.Certificate)
	next := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}

	svc := &pausedStart{Manager: env.svc}
	relay, err := sshgw.NewRelay(sshgw.Config{}, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	start := quictest.SSH(t, env.svc.AgentTLSOptions(), relay.ServeQUIC)
	run := func(key *tls.Certificate) (sshwire.Message, string) {
		t.Helper()
		ch, err := start(ctx, key, sshwire.Open{Operation: "exec", Box: concBox, Account: concAccount, Command: "cat"})
		if err != nil {
			t.Fatal(err)
		}
		defer ch.Close()
		_ = ch.Data.Close()
		var stderr bytes.Buffer
		result, err := ch.Receive(nil, &stderr, func() error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		return result, stderr.String()
	}
	// The replacement is first used while the old key's stream waits to start.
	svc.beforeStart = func() {
		state := *peer.TLS
		state.PeerCertificates = []*x509.Certificate{leaf}
		state.VerifiedChains = [][]*x509.Certificate{{leaf, peer.TLS.VerifiedChains[0][1]}}
		used := peer.Clone(ctx)
		used.TLS = &state
		if _, err := env.svc.Admit(used); err != nil {
			t.Error(err)
		}
	}
	if res, stderr := run(&cert); !bytes.Equal(res.Payload, sshwire.ExitStatusPayload(sshwire.ExitError)) || !strings.Contains(stderr, "session ended") {
		t.Fatalf("command of a retired key: %v, %q", res, stderr)
	}
	if res, stderr := run(&next); !bytes.Equal(res.Payload, sshwire.ExitStatusPayload(0)) {
		t.Fatalf("command of the current key: %v, %q", res, stderr)
	}
}
