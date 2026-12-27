// Package enrollproto defines the dependency-neutral JSON wire types and route
// paths shared between Baxter enrollment handlers (internal/enroll) and
// the static gw client (internal/gwclient).
package enrollproto

import "time"

const (
	// RouteEnroll is the bootstrap enrollment endpoint.
	RouteEnroll = "/gw/v1/enroll"
	// RouteEnrollCheck is the nonallocating bootstrap issuer check endpoint.
	RouteEnrollCheck = "/gw/v1/enroll/check"
	// RouteRenew is the leaf renewal endpoint. It needs mTLS, except for an
	// expired certificate that a sub-identity kept alive.
	RouteRenew = "/gw/v1/renew"
	// RouteMint gives an enrolled agent a ticket for a sub-identity.
	RouteMint = "/gw/v1/mint"

	// ReviveContext separates the signatures in RenewRequest.Proof from
	// all others by the same key.
	ReviveContext = "baxter-renew-expired-v1"

	// EnrollmentExpiresHeader carries the authenticated identity's RFC3339Nano
	// enrollment deadline on Baxter control responses so gw can warn near expiry
	// without an extra capabilities round trip or a cached copy on disk.
	EnrollmentExpiresHeader = "X-Gw-Enrollment-Expires"

	// LogsTruncatedHeader is "true" on a GET /gw/v1/logs response whose
	// 24-hour window lost its oldest lines to Baxter's size limit.
	LogsTruncatedHeader = "X-Gw-Logs-Truncated"
)

// LogsTransferTimeout bounds sending a GET /gw/v1/logs response. The window
// holds up to 32 MiB, more than the 30-second deadline of other control
// responses lets a slow link receive; ten minutes covers links down to about
// 450 kbit/s.
const LogsTransferTimeout = 10 * time.Minute

// EnrollRequest is the JSON body for POST /gw/v1/enroll. Baxter
// chooses the agent's name and returns it in EnrollResponse.Name.
type EnrollRequest struct {
	Origin             string `json:"origin"`
	CSR                string `json:"csr"`
	ExpectedIssuerSPKI string `json:"expected_issuer_spki,omitempty"`
}

// EnrollResponse is the JSON response from POST /gw/v1/enroll.
type EnrollResponse struct {
	Origin              string `json:"origin"`
	Name                string `json:"name"`
	Client              string `json:"client"`
	PrincipalID         string `json:"principal_id"`
	Nonce               string `json:"nonce"`
	Certificate         string `json:"certificate"`
	IssuerCert          string `json:"issuer_cert"`
	IssuerSPKI          string `json:"issuer_spki"`
	EnrolledAt          string `json:"enrolled_at"`
	NotBefore           string `json:"not_before"`
	NotAfter            string `json:"not_after"`
	EnrollmentExpiresAt string `json:"enrollment_expires_at"`
	// Parent and LeaseSeconds are only set for a sub-identity. With a lease,
	// certificates last that long, and renewals keep the key.
	Parent       string `json:"parent,omitempty"`
	LeaseSeconds int64  `json:"lease_seconds,omitempty"`
}

// MintRequest is the JSON body for POST /gw/v1/mint.
type MintRequest struct {
	LeaseSeconds int64 `json:"lease_seconds,omitempty"`
}

// MintResponse has the ticket that enrolls one sub-identity, in place of a
// bootstrap token.
type MintResponse struct {
	Ticket    string `json:"ticket"`
	ExpiresAt string `json:"expires_at"`
}

// CheckRequest is the JSON body for POST /gw/v1/enroll/check.
type CheckRequest struct {
	Origin string `json:"origin"`
}

// CheckResponse is the JSON response from POST /gw/v1/enroll/check.
type CheckResponse struct {
	Origin     string `json:"origin"`
	Client     string `json:"client"`
	IssuerSPKI string `json:"issuer_spki"`
}

// RenewRequest proves possession of the replacement key.
type RenewRequest struct {
	CSR string `json:"csr"`
	// Certificate and Proof replace mTLS for an expired certificate: its PEM,
	// and a signature by its key over CSR.
	Certificate string `json:"certificate,omitempty"`
	Proof       []byte `json:"proof,omitempty"`
}

// RenewResponse is the JSON response from POST /gw/v1/renew.
type RenewResponse struct {
	Renewed             bool   `json:"renewed"`
	Name                string `json:"name"`
	Client              string `json:"client"`
	PrincipalID         string `json:"principal_id"`
	Certificate         string `json:"certificate,omitempty"`
	IssuerCert          string `json:"issuer_cert"`
	IssuerSPKI          string `json:"issuer_spki"`
	NotBefore           string `json:"not_before,omitempty"`
	NotAfter            string `json:"not_after"`
	EnrollmentExpiresAt string `json:"enrollment_expires_at"`
}
