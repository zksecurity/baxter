package tlsutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// DefaultMaxAgentConnections limits concurrent connections on the UDP listener.
const DefaultMaxAgentConnections = 512

// anonymousConnLifetime limits a connection without a client certificate.
// Only enrollment uses one, for a single request.
const anonymousConnLifetime = time.Minute

// connectionLimit is why Baxter closes a connection that has no place, see TooManyConnections.
const connectionLimit = "connection limit"

// SSHProtocol identifies one Baxter SSH session over QUIC.
const SSHProtocol = "baxter-ssh/1"

// AgentQUIC shares one UDP socket between HTTP/3 and SSH sessions. Accept
// only completed handshakes, including for operations that change state.
type AgentQUIC struct {
	transport *quic.Transport
	ln        *quic.Listener
	api       *http3.Server
	ssh       func(*quic.Conn)
	limits    connLimits
	pending   *handshakes
	mu        sync.Mutex
	active    map[*quic.Conn]struct{}
	anonymous map[netip.Prefix]int
	agents    map[string]int   // connections for each agent
	now       func() time.Time // the clock that certificates are checked with
	// anonymousLifetime is anonymousConnLifetime, except in tests.
	anonymousLifetime time.Duration
	closeOnce         sync.Once
}

// connLimits keeps connections without a client certificate apart, so that
// they cannot take the place of enrolled agents.
type connLimits struct {
	enrolled, perAgent, anonymous, perAddress int
}

func newConnLimits(limit int) connLimits {
	return connLimits{
		enrolled:   limit,
		perAgent:   min(limit, max(4, limit/4)),
		anonymous:  min(limit, max(4, limit/4)),
		perAddress: min(limit, max(4, limit/16)),
	}
}

// admit counts c and returns the function that ends its place, or false when
// the limit for its kind is reached. leaf is the verified certificate, or nil.
func (s *AgentQUIC) admit(c *quic.Conn, leaf *x509.Certificate) (func(), bool) {
	from, enrolled := AddressGroup(c.RemoteAddr()), leaf != nil
	agent := ""
	if enrolled {
		// The name stays when an agent renews its key. By key, the connections from before a
		// renewal would leave it room for as many again.
		agent = leaf.Subject.CommonName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		return nil, false
	}
	anonymous := 0
	for _, n := range s.anonymous {
		anonymous += n
	}
	if enrolled {
		if len(s.active)-anonymous >= s.limits.enrolled || s.agents[agent] >= s.limits.perAgent {
			return nil, false
		}
		s.agents[agent]++
	} else {
		if anonymous >= s.limits.anonymous || s.anonymous[from] >= s.limits.perAddress {
			return nil, false
		}
		s.anonymous[from]++
	}
	s.active[c] = struct{}{}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.active, c)
		if enrolled {
			if s.agents[agent]--; s.agents[agent] == 0 {
				delete(s.agents, agent)
			}
		} else if s.anonymous[from]--; s.anonymous[from] == 0 {
			delete(s.anonymous, from)
		}
	}, true
}

// AddressGroup returns the IPv4 address, or the /64 network of an IPv6
// address, as one host usually has all of the latter.
func AddressGroup(a net.Addr) netip.Prefix {
	ap, ok := a.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		return netip.Prefix{}
	}
	ip := ap.AddrPort().Addr().Unmap().WithZone("")
	bits := ip.BitLen()
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}

// ListenQUIC takes ownership of the socket on success. The caller supplies
// the same agent TLS policy for static or reloadable server certificates.
func ListenQUIC(socket net.PacketConn, cfg *tls.Config, h http.Handler, ssh func(*quic.Conn), limit int) (*AgentQUIC, error) {
	if limit <= 0 {
		limit = DefaultMaxAgentConnections
	}
	tc := cfg.Clone()
	tc.NextProtos = []string{http3.NextProtoH3, SSHProtocol}
	tc.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		c := cfg
		if cfg.GetConfigForClient != nil {
			var err error
			c, err = cfg.GetConfigForClient(hello)
			if err != nil {
				return nil, err
			}
			if c == nil {
				c = cfg
			}
		}
		c = c.Clone()
		c.NextProtos = tc.NextProtos
		// HTTP/3 also carries initial enrollment. An SSH-only connection
		// must be authenticated at the handshake, before reading any stream.
		if !slices.Contains(hello.SupportedProtos, http3.NextProtoH3) {
			c.ClientAuth = tls.RequireAndVerifyClientCert
		}
		return c, nil
	}
	pending := newHandshakes(limit)
	tr := &quic.Transport{Conn: socket, VerifySourceAddress: pending.verify, ConnContext: pending.start}
	ln, err := tr.Listen(tc, &quic.Config{
		HandshakeIdleTimeout:  DefaultHandshakeTimeout,
		MaxIdleTimeout:        2 * time.Minute,
		MaxIncomingStreams:    32,
		MaxIncomingUniStreams: 4,
	})
	if err != nil {
		_ = tr.Close()
		return nil, err
	}
	api := &http3.Server{
		MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Limit each control stream independently. Authorized data routes
			// replace these deadlines with those of the matching grant.
			rc := http.NewResponseController(w)
			until := time.Now().Add(30 * time.Second)
			_ = rc.SetReadDeadline(until)
			_ = rc.SetWriteDeadline(until)
			h.ServeHTTP(w, r)
		}),
	}
	now := cfg.Time
	if now == nil {
		now = time.Now
	}
	return &AgentQUIC{now: now, transport: tr, ln: ln, api: api, ssh: ssh, limits: newConnLimits(limit), pending: pending,
		active: make(map[*quic.Conn]struct{}), anonymous: make(map[netip.Prefix]int), agents: make(map[string]int), anonymousLifetime: anonymousConnLifetime}, nil
}

func (s *AgentQUIC) Addr() net.Addr { return s.ln.Addr() }

func (s *AgentQUIC) Serve() error {
	var workers sync.WaitGroup
	defer workers.Wait()
	defer s.Close()
	for {
		c, err := s.ln.Accept(context.Background())
		if err != nil {
			if errors.Is(err, quic.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.pending.finish(c)
		state := c.ConnectionState().TLS
		enrolled := len(state.VerifiedChains) > 0
		var leaf *x509.Certificate
		lifetime := s.anonymousLifetime
		if enrolled {
			leaf = state.PeerCertificates[0]
			lifetime = leaf.NotAfter.Sub(s.now())
		}
		leave, ok := s.admit(c, leaf)
		if !ok {
			_ = c.CloseWithError(1, connectionLimit)
			continue
		}
		workers.Go(func() {
			defer leave()
			defer c.CloseWithError(0, "")
			// No request is valid after the certificate, but the connection would keep its
			// place. An SSH session goes on when the agent renews, and has its own checks.
			if state.NegotiatedProtocol != SSHProtocol {
				expire := time.AfterFunc(lifetime, func() { _ = c.CloseWithError(1, "certificate required") })
				defer expire.Stop()
			}
			switch state.NegotiatedProtocol {
			case http3.NextProtoH3:
				_ = s.api.ServeQUICConn(c)
			case SSHProtocol:
				if s.ssh != nil && enrolled {
					s.ssh(c)
				} else {
					_ = c.CloseWithError(1, "SSH unavailable")
				}
			}
		})
	}
}

// Close interrupts blocked streams as well as future accepts.
func (s *AgentQUIC) Close() error {
	s.closeOnce.Do(func() {
		_ = s.ln.Close()
		// Transport.Close silently discards its connections. Send a close
		// frame first so a long poll can reconnect without an idle timeout.
		s.mu.Lock()
		active := s.active
		s.active = nil
		s.mu.Unlock()
		for c := range active {
			_ = c.CloseWithError(0, "server shutting down")
		}
		_ = s.transport.Close()
		_ = s.transport.Conn.Close()
	})
	return nil
}

// PinnedHTTPClientOptions configures NewPinnedHTTP3Client.
type PinnedHTTPClientOptions struct {
	ClientCert            *tls.Certificate
	Now                   func() time.Time
	HandshakeTimeout      time.Duration
	ResponseHeaderTimeout time.Duration
	RequestTimeout        time.Duration
	IdleConnTimeout       time.Duration
}

type originBoundTransport struct {
	origin        CanonicalOrigin
	base          *http3.Transport
	headerTimeout time.Duration
}

func (t *originBoundTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("tlsutil: request URL is required")
	}
	if req.URL.Scheme != "https" {
		return nil, errors.New("tlsutil: pinned Baxter client requires lowercase https scheme")
	}
	if req.URL.User != nil {
		return nil, errors.New("tlsutil: request URL must not include credentials")
	}
	reqOrigin, err := CanonicalizeOrigin("https://" + req.URL.Host)
	if err != nil || reqOrigin.Canonical != t.origin.Canonical {
		return nil, errors.New("tlsutil: request origin does not match pinned Baxter origin")
	}
	if req.Host != "" {
		hostOrigin, err := CanonicalizeOrigin("https://" + req.Host)
		if err != nil || hostOrigin.Canonical != t.origin.Canonical {
			return nil, errors.New("tlsutil: request Host header does not match pinned Baxter origin")
		}
	}
	if t.headerTimeout <= 0 {
		return t.base.RoundTrip(req)
	}
	// The long-poll and log clients allow a longer transfer after headers.
	ctx, cancel := context.WithCancel(req.Context())
	timer := time.AfterFunc(t.headerTimeout, cancel)
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if !timer.Stop() {
		cancel()
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil, context.DeadlineExceeded
	}
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelBody{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelBody) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

func (t *originBoundTransport) CloseIdleConnections() {
	t.base.CloseIdleConnections()
}

// NewPinnedHTTP3Client dials only the configured origin. Each connection
// owns its UDP socket so CloseIdleConnections also releases the socket.
func NewPinnedHTTP3Client(origin CanonicalOrigin, pins []PinnedSPKI, opts PinnedHTTPClientOptions) (*http.Client, error) {
	tc, err := PinnedGatewayTLSConfig(origin, pins, PinnedTLSOptions{ClientCert: opts.ClientCert, Now: opts.Now})
	if err != nil {
		return nil, err
	}
	timeout := opts.RequestTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := &http3.Transport{
		TLSClientConfig: tc,
		QUICConfig:      &quic.Config{HandshakeIdleTimeout: opts.HandshakeTimeout, MaxIdleTimeout: opts.IdleConnTimeout, KeepAlivePeriod: 15 * time.Second},
		Dial: func(ctx context.Context, _ string, cfg *tls.Config, qcfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, origin.DialAddr(), cfg, qcfg)
		},
	}
	return &http.Client{Transport: &originBoundTransport{origin: origin, base: tr, headerTimeout: opts.ResponseHeaderTimeout}, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("tlsutil: redirects are disallowed for Baxter requests")
		}}, nil
}
