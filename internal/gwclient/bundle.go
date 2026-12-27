package gwclient

import (
	"context"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"crypto/mldsa"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/bearer"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/strictjson"
	"github.com/zksecurity/baxter/internal/tlsutil"
)

const (
	bundlePrefix = "bxbundle1:"
	// MaxBundleBytes bounds the text of a bundle.
	MaxBundleBytes = 64 << 10
)

var errBundleNeedsEmpty = withHint(errors.New("this workspace is already enrolled; use the bundle in an empty directory, or set BX_DIR to one"))

// Bundle has what another machine needs to enroll one sub-identity: the
// address and certificate of Baxter, and a ticket that works once. The machine
// makes its own key.
type Bundle struct {
	Origin     string `json:"origin"`
	ServerCert string `json:"server_cert"`
	Ticket     string `json:"ticket"`
	ExpiresAt  string `json:"expires_at"`
}

// String returns the bundle as one line of text. It is a secret until used.
func (b *Bundle) String() string {
	data, _ := strictjson.Marshal(b)
	return bundlePrefix + base64.RawURLEncoding.EncodeToString(data)
}

// ParseBundle reads the text of a bundle. Errors never quote it.
func ParseBundle(text string) (*Bundle, error) {
	enc, ok := strings.CutPrefix(strings.TrimSpace(text), bundlePrefix)
	if !ok || len(text) > MaxBundleBytes {
		return nil, errors.New("this is not a bundle from \"bx mint\"")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(enc)
	if err != nil {
		return nil, errors.New("the bundle is damaged")
	}
	var b Bundle
	if err := strictjson.Unmarshal(data, &b, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, errors.New("the bundle is damaged, or from another version of bx")
	}
	if _, err := b.endpoint(); err != nil {
		return nil, err
	}
	if !bearer.ValidTicket(b.Ticket) {
		return nil, errors.New("the bundle has no valid ticket")
	}
	return &b, nil
}

func (b *Bundle) endpoint() (EndpointConfig, error) {
	origin, err := tlsutil.CanonicalizeOrigin(b.Origin)
	if err != nil || origin.Canonical != b.Origin {
		return EndpointConfig{}, errors.New("the bundle has no valid address of Baxter")
	}
	pins, err := tlsutil.ParsePinnedServerCerts([]byte(b.ServerCert))
	if err != nil {
		return EndpointConfig{}, errors.New("the bundle has no valid certificate of Baxter")
	}
	return EndpointConfig{Origin: origin, ServerPins: pins}, nil
}

func (b *Bundle) files() []stageFile {
	if b == nil {
		return nil
	}
	return []stageFile{{originFilename, []byte(b.Origin + "\n")}, {serverCertFilename, []byte(b.ServerCert)}}
}

func initBundle(ctx context.Context, opts InitOptions, getenv GetenvFunc, nowFn func() time.Time) (InitResult, error) {
	endpoint, err := opts.Bundle.endpoint()
	if err != nil {
		return InitResult{}, err
	}
	if opts.Replace {
		return InitResult{}, errBundleNeedsEmpty
	}
	dir := getenv(EnvDir)
	if dir == "" {
		cwd, err := resolveWorkingDir(opts.Cwd)
		if err != nil {
			return InitResult{}, err
		}
		dir = filepath.Join(cwd, DefaultStateDirName)
	} else if err := validateCleanAbsPath(dir); err != nil {
		return InitResult{}, safeWrap(fmt.Sprintf("%s must be a clean absolute path", EnvDir), err)
	}
	return initNewWorkspace(ctx, dir, endpoint, opts.Bundle.Ticket, opts, nowFn)
}

// UseBundledEndpoint sets BX_ORIGIN and BX_SERVER_CERT from a workspace that
// was enrolled with a bundle, for bx and the tools it starts. It does nothing if
// either is set already.
func UseBundledEndpoint(cwd string, getenv GetenvFunc, setenv func(string, string) error) {
	if getenv(EnvOrigin) != "" || getenv(EnvServerCert) != "" {
		return
	}
	ws, err := DiscoverExisting(context.Background(), cwd, getenv)
	if err != nil {
		return
	}
	defer ws.Close()
	origin, err := readPrivateFileAt(ws.dirFD, originFilename, 4096)
	if err != nil {
		return
	}
	if _, err := readPrivateFileAt(ws.dirFD, serverCertFilename, MaxBundleBytes); err != nil {
		return
	}
	if setenv(EnvOrigin, strings.TrimSpace(string(origin))) == nil {
		_ = setenv(EnvServerCert, filepath.Join(ws.Path, serverCertFilename))
	}
}

// Mint returns a bundle for a new sub-identity of this workspace's identity.
func (s *GatewaySession) Mint(ctx context.Context, lease time.Duration, getenv GetenvFunc) (*Bundle, error) {
	cert, err := os.ReadFile(defaultGetenv(getenv)(EnvServerCert))
	if err != nil {
		return nil, safeWrap(fmt.Sprintf("could not read %s", EnvServerCert), err)
	}
	if err := s.markMinted(ctx); err != nil {
		return nil, err
	}
	resp, err := postMint(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical, lease)
	if err != nil {
		return nil, err
	}
	b := &Bundle{Origin: s.Endpoint.Origin.Canonical, ServerCert: string(cert), Ticket: resp.Ticket, ExpiresAt: resp.ExpiresAt}
	if _, err := ParseBundle(b.String()); err != nil {
		return nil, err
	}
	return b, nil
}

func (s *GatewaySession) markMinted(ctx context.Context) error {
	lock, err := s.Workspace.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	gen, err := s.Workspace.loadCurrentGenerationLocked()
	if err != nil || gen.Record.Minted {
		return err
	}
	rec := gen.Record
	rec.Minted = true
	_, err = s.Workspace.publishGenerationLocked(gen.ID, gen.PrivateKey, rec, nil)
	return err
}

// Hold keeps the identity alive until ctx ends, by renewing its certificate.
// It returns an error when Baxter no longer accepts the identity or the
// certificate has run out.
func (s *GatewaySession) Hold(ctx context.Context) error {
	if s.rotation == nil {
		return errors.New("renewal is not running")
	}
	select {
	case <-ctx.Done():
		return nil
	case <-s.rotation.done:
		if ctx.Err() != nil {
			return nil
		}
		return ErrIdentityRejected
	}
}

// reviveExpired renews an expired certificate that a sub-identity may have
// kept alive. It returns nil if there is nothing to do or Baxter refuses.
func reviveExpired(ctx context.Context, ws *Workspace, gen *LoadedGeneration, ep EndpointConfig, now func() time.Time) *LoadedGeneration {
	if !gen.Record.Minted || now().Before(gen.NotAfter) {
		return nil
	}
	lock, err := ws.LockExclusiveContext(ctx)
	if err != nil {
		return nil
	}
	defer lock.Unlock()
	fresh, err := ws.loadCurrentGenerationLocked()
	if err != nil || fresh.ID != gen.ID {
		return nil
	}
	if now().Before(fresh.NotAfter) {
		return fresh // another command was faster
	}
	return reviveExpiredLocked(ctx, ws, fresh, ep, now)
}

func reviveExpiredLocked(ctx context.Context, ws *Workspace, gen *LoadedGeneration, ep EndpointConfig, now func() time.Time) *LoadedGeneration {
	if !gen.Record.Minted || now().Before(gen.NotAfter) {
		return nil
	}
	key, keyPEM, err := generateMLDSA65Key()
	if err != nil {
		return nil
	}
	csr, err := agentpki.CreateCSR(key)
	if err != nil {
		return nil
	}
	proof, err := gen.PrivateKey.Sign(nil, csr, &mldsa.Options{Context: enrollproto.ReviveContext})
	if err != nil {
		return nil
	}
	cl, err := tlsutil.NewPinnedHTTP3Client(ep.Origin, ep.ServerPins, tlsutil.PinnedHTTPClientOptions{Now: now, RequestTimeout: defaultControlTimeout})
	if err != nil {
		return nil
	}
	defer cl.CloseIdleConnections()
	var resp enrollproto.RenewResponse
	req := enrollproto.RenewRequest{CSR: string(csr), Certificate: gen.Record.CertificatePEM, Proof: proof}
	if err := doJSONRequest(ctx, cl, http.MethodPost, ep.Origin.Canonical+enrollproto.RouteRenew, "", req, maxControlResponseBytes, &resp); err != nil || !resp.Renewed {
		return nil
	}
	rec, _, err := verifyAndBuildRenewRecord(resp, gen, key, now().UTC())
	if err != nil {
		return nil
	}
	renewed, err := ws.publishGenerationLocked(gen.ID, key, rec, keyPEM)
	if err != nil {
		return nil
	}
	return renewed
}
