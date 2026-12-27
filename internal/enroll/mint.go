package enroll

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/bearer"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/gwcompat"
)

// An enrolled agent can mint sub-identities, for example for a container. Each
// has its own key and name, and acts with the permissions of the agent at the
// top of its tree. It ends together with every identity above it.

const (
	ticketLifetime      = 10 * time.Minute
	maxTicketsPerParent = 32
	maxTickets          = 4096
	minLease            = time.Minute
	maxLease            = time.Hour
	maxMintBodyBytes    = 1 << 10
)

// ticket enrolls one sub-identity. Tickets do not survive a restart or a lock.
type ticket struct {
	parent  agentpki.SealedPrincipal
	client  string
	lease   time.Duration
	expires time.Time
}

var errParentGone = &APIError{Status: http.StatusForbidden, Code: errcode.ClientDisabled, Message: "an identity above this one has ended"}

// ServeMint handles POST /gw/v1/mint.
func (s *Service) ServeMint(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	r = gwcompat.Mark(r)
	if r.Method != http.MethodPost {
		writeAPIError(w, &APIError{Status: http.StatusMethodNotAllowed, Code: errcode.MethodNotAllowed, Message: "POST is required"})
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		s.logUnauthenticated(r.Method, RouteMint, "unauthorized", start)
		writeAPIError(w, &APIError{Status: http.StatusUnauthorized, Code: errcode.Unauthorized, Message: "verified client certificate is required"})
		return
	}
	var req enrollproto.MintRequest
	apiErr := decodeStrictJSON(r, maxMintBodyBytes, &req, true)
	if apiErr == nil && req.LeaseSeconds != 0 &&
		(req.LeaseSeconds < int64(minLease/time.Second) || req.LeaseSeconds > int64(maxLease/time.Second)) {
		apiErr = &APIError{Status: http.StatusBadRequest, Code: errcode.InvalidRequest, Message: "a lease lasts between 1 minute and 1 hour"}
	}
	var (
		client, principalID string
		resp                enrollproto.MintResponse
	)
	if apiErr == nil {
		func() {
			s.mu.Lock()
			defer s.unlock()
			now := s.now().UTC()
			var parent agentpki.SealedPrincipal
			if parent, apiErr = s.authenticateLocked(r, now); apiErr != nil {
				return
			}
			client, principalID = parent.Client(), parent.ID()
			if gwcompat.Check(r.Context()) != nil {
				apiErr = upgradeRequired
				return
			}
			token, err := s.addTicketLocked(ticket{
				parent: parent, client: client,
				lease: time.Duration(req.LeaseSeconds) * time.Second, expires: now.Add(ticketLifetime),
			}, now)
			if err != nil {
				apiErr = err
				return
			}
			resp = enrollproto.MintResponse{Ticket: token, ExpiresAt: now.Add(ticketLifetime).Format(time.RFC3339Nano)}
			s.logOutcomeLocked(r.Method, RouteMint, client, principalID, "ok", start)
		}()
	}
	if apiErr != nil {
		s.logOutcome(r.Method, RouteMint, client, principalID, apiErr.Code.String(), start)
		writeAPIError(w, apiErr)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) addTicketLocked(t ticket, now time.Time) (string, *APIError) {
	if above, ok := s.store.Ancestors(t.parent.Name()); !ok || len(above) >= maxDepth {
		return "", &APIError{Status: http.StatusConflict, Code: errcode.QuotaExceeded, Message: "sub-identities are nested too deeply"}
	}
	open := 0
	for key, other := range s.tickets {
		if !now.Before(other.expires) {
			delete(s.tickets, key)
		} else if other.parent.ID() == t.parent.ID() {
			open++
		}
	}
	if open >= maxTicketsPerParent || len(s.tickets) >= maxTickets {
		return "", &APIError{Status: http.StatusTooManyRequests, Code: errcode.RateLimited, Message: "too many unused tickets", RetryAfter: int(ticketLifetime / time.Second)}
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", &APIError{Status: http.StatusInternalServerError, Code: errcode.InternalError, Message: "failed to generate a ticket"}
	}
	token := bearer.TicketPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	s.tickets[sha256.Sum256([]byte(token))] = t
	return token, nil
}

// maxDepth is how many identities can be above one.
const maxDepth = 8

// ticketLocked finds a ticket without using it up. The parent has to be
// enrolled still, with the same key or a newer one.
func (s *Service) ticketLocked(token string, now time.Time) (ticket, bool) {
	if !bearer.ValidTicket(token) || s.store == nil {
		return ticket{}, false
	}
	t, ok := s.tickets[sha256.Sum256([]byte(token))]
	if !ok || !now.Before(t.expires) {
		return ticket{}, false
	}
	claims, ok := s.store.LookupEnrollment(t.parent.Name())
	if !ok || claims.Nonce != t.parent.Nonce() {
		return ticket{}, false
	}
	if _, enabled := s.state.clients[t.client]; !enabled {
		return ticket{}, false
	}
	return t, true
}

// enrolledFromLocked returns the enrollment time that limits p: that of the
// agent at the top of its tree. ok is false if an identity above it is gone.
func (s *Service) enrolledFromLocked(p agentpki.SealedPrincipal) (int64, bool) {
	above, ok := s.store.Ancestors(p.Name())
	if !ok {
		return 0, false
	}
	if len(above) > 0 {
		return above[len(above)-1].EnrolledAtUnixNano, true
	}
	return p.EnrolledAtUnixNano(), true
}

func (s *Service) certLifetimeLocked(lease time.Duration) time.Duration {
	if lease > 0 {
		return min(lease, s.state.certLifetime)
	}
	return s.state.certLifetime
}

// peerLocked returns the peer for a verified certificate, which for a
// sub-identity acts as the agent at the top.
func (s *Service) peerLocked(self agentpki.SealedPrincipal) (Peer, *APIError) {
	peer := Peer{principal: self, self: self, store: s.store, published: &s.published}
	above, ok := s.store.Ancestors(self.Name())
	if !ok {
		return Peer{}, errParentGone
	}
	if len(above) == 0 {
		return peer, nil
	}
	acting, err := self.ActingAs(above[len(above)-1])
	if err != nil {
		return Peer{}, errParentGone
	}
	peer.principal, peer.lease = acting, s.store.Lease(self.Name())
	s.keepAliveLocked(above, self.NotAfter())
	return peer, nil
}

// keepAliveLocked lets the identities above a working sub-identity renew their
// certificate after it has expired, as an agent may only wait meanwhile. An
// identity with a lease has to renew in time on its own.
func (s *Service) keepAliveLocked(above []agentpki.IdentityClaims, until time.Time) {
	if len(s.aliveUntil) >= s.maxTrackedRenew {
		now := s.now()
		for name, at := range s.aliveUntil {
			if !now.Before(at) {
				delete(s.aliveUntil, name)
			}
		}
	}
	for _, claims := range above {
		if s.store.Lease(claims.Name) == 0 && until.After(s.aliveUntil[claims.Name]) {
			s.aliveUntil[claims.Name] = until
		}
	}
}

// expiredLeaf returns the certificate of a renewal without mTLS, if the
// request was signed with its key.
func expiredLeaf(req enrollproto.RenewRequest) *x509.Certificate {
	if req.CSR == "" || len(req.Proof) == 0 {
		return nil
	}
	ders, err := agentpki.DecodeStrictPEMBlocks([]byte(req.Certificate), "CERTIFICATE", 1)
	if err != nil || len(ders) != 1 {
		return nil
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil || agentpki.ValidateLeafProfile(leaf) != nil {
		return nil
	}
	key, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || mldsa.Verify(key, []byte(req.CSR), req.Proof, &mldsa.Options{Context: enrollproto.ReviveContext}) != nil {
		return nil
	}
	return leaf
}

// authenticateExpiredLocked accepts an expired certificate as long as a
// sub-identity keeps it alive, and returns until when.
func (s *Service) authenticateExpiredLocked(leaf *x509.Certificate, now time.Time) (agentpki.SealedPrincipal, time.Time, *APIError) {
	expired := &APIError{Status: http.StatusUnauthorized, Code: errcode.CertificateExpired, Message: "client certificate is outside its validity period"}
	if apiErr := s.availableLocked(); apiErr != nil {
		return agentpki.SealedPrincipal{}, time.Time{}, apiErr
	}
	until := s.aliveUntil[leaf.Subject.CommonName]
	if now.Before(leaf.NotAfter) || !now.Before(until) {
		return agentpki.SealedPrincipal{}, time.Time{}, expired
	}
	p, apiErr := s.verifyEnrollmentLocked(leaf, leaf.NotAfter.Add(-time.Second), false)
	if apiErr != nil {
		return agentpki.SealedPrincipal{}, time.Time{}, apiErr
	}
	enrolledFrom, ok := s.enrolledFromLocked(p)
	if !ok {
		return agentpki.SealedPrincipal{}, time.Time{}, errParentGone
	}
	if !now.Before(computeEnrollmentExpiresAt(enrolledFrom, s.state.maxIdentityAge, s.state.ca.Cert.NotAfter)) {
		return agentpki.SealedPrincipal{}, time.Time{}, &APIError{Status: http.StatusForbidden, Code: errcode.EnrollmentExpired, Message: "enrollment has exceeded maximum age"}
	}
	return p, until, nil
}

// Member returns the name of the sub-identity behind the peer, or "" when the
// agent at the top acts itself.
func (p Peer) Member() string {
	if p.self.Name() == p.principal.Name() {
		return ""
	}
	return p.self.Name()
}

// Leased reports whether the peer's certificate is short because of a lease.
func (p Peer) Leased() bool { return p.lease > 0 }

// Owner returns the peer for state that outlives this certificate, such as a
// session. It stays current as long as the agent at the top is enrolled,
// whichever of its identities started that state.
func (p Peer) Owner() Peer {
	p.ownerOnly, p.self, p.lease = true, p.principal, 0
	return p
}
