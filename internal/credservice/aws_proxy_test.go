package credservice

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	stsfake "github.com/zksecurity/baxter/internal/testfixture/sts"
)

type awsRoundTrip func(*http.Request) (*http.Response, error)

func (f awsRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAWSRevokeInFlight(t *testing.T) {
	for _, stage := range []string{"AssumeRole", "GetObject", "PassRole"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			started := make(chan struct{})
			canceled := make(chan struct{})
			block := func(r *http.Request) {
				close(started)
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-ctx.Done():
				}
			}
			var roles, reads atomic.Int32
			issuer := stsfake.NewServer(t, time.Now, func(r *http.Request, _ stsfake.Call) bool {
				if roles.Add(1) != 1 {
					t.Error("unexpected second role request")
					return false
				}
				if stage == "AssumeRole" {
					block(r)
					return false
				}
				return true
			})
			provider := awsRoundTrip(func(r *http.Request) (*http.Response, error) {
				if reads.Add(1) == 1 && stage != "AssumeRole" {
					block(r)
				} else {
					t.Error("unexpected provider request")
				}
				return nil, context.Canceled
			})

			cfg := concConfig(t)
			cfg.AWS = aws.Config{RoleARN: "arn:aws:iam::123456789012:role/fixture", Region: "us-east-1",
				STSEndpointURL: issuer.URL, AccessKeyID: "test-issuer", SecretAccessKey: secret.New("test-issuer-key")}
			const role = "arn:aws:iam::123456789012:role/worker"
			cfg.CredentialGroups["reports"] = []string{
				"aws:s3:GetObject us-east-1@arn:aws:s3:::example-bucket/reports/*",
				"aws:lambda:UpdateFunctionConfiguration us-east-1@arn:aws:lambda:us-east-1:123456789012:function:worker",
				"aws:iam:PassRole us-east-1@" + role,
			}
			cfg.Access["reports"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
			m := newConcManager(t, cfg)
			peer, id := enrollTestPeer(t, m)
			other, _ := enrollTestPeer(t, m)
			granted := PairInput{Permission: "aws:s3:GetObject", Target: "us-east-1@arn:aws:s3:::example-bucket/reports/one"}
			h := m.AgentHandler(map[string]AgentOperation{aws.ProxyRoute: m.AWSOperation(provider)})
			request := func(agent *http.Request) int {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, enrolled.Origin+aws.ProxyRoute+"s3/us-east-1/example-bucket/reports/one", nil)
				if stage == "PassRole" {
					r = httptest.NewRequestWithContext(ctx, http.MethodPut, enrolled.Origin+aws.ProxyRoute+"lambda/us-east-1/2015-03-31/functions/worker/configuration", strings.NewReader(`{"Role":"`+role+`"}`))
					r.Header.Set("Content-Type", "application/json")
				}
				r.TLS = agent.TLS
				out := httptest.NewRecorder()
				h.ServeHTTP(out, r)
				return out.Code
			}
			if stage == "PassRole" {
				// A live function grant alone cannot convey the execution role.
				input := PairInput{Permission: "aws:lambda:UpdateFunctionConfiguration", Target: "us-east-1@arn:aws:lambda:us-east-1:123456789012:function:worker"}
				pending, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, Pairs: []PairInput{input}})
				if err != nil {
					t.Fatal(err)
				}
				approveRequest(t, m, pending.RequestID)
				if code := request(peer); code != http.StatusForbidden || roles.Load() != 0 {
					t.Fatalf("missing PassRole: HTTP %d and %d role requests", code, roles.Load())
				}
				granted = PairInput{Permission: "aws:iam:PassRole", Target: "us-east-1@" + role}
			}
			pending, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, Pairs: []PairInput{granted}})
			if err != nil {
				t.Fatal(err)
			}
			grant := approveRequest(t, m, pending.RequestID)
			if code := request(other); code != http.StatusForbidden || roles.Load() != 0 {
				t.Fatalf("second agent got HTTP %d and made %d role requests", code, roles.Load())
			}
			done := make(chan int, 1)
			go func() { done <- request(peer) }()
			select {
			case <-started:
			case code := <-done:
				t.Fatalf("HTTP %d before reaching %s", code, stage)
			case <-ctx.Done():
				t.Fatal("request did not reach provider")
			}
			if err := m.RevokeGrant(ctx, pending.SessionID, grant.GrantID, concApprover, nil); err != nil {
				t.Fatal(err)
			}
			select {
			case <-canceled:
			case <-ctx.Done():
				t.Fatal("revocation did not cancel provider call")
			}
			select {
			case code := <-done:
				if code != http.StatusForbidden {
					t.Errorf("revoked request returned HTTP %d", code)
				}
			case <-ctx.Done():
				t.Fatal("agent request did not end")
			}
			if code := request(peer); code != http.StatusForbidden {
				t.Fatalf("another request after revocation returned HTTP %d", code)
			}
		})
	}
}

// deadlines records what a handler sets on its connection.
type deadlines struct {
	*httptest.ResponseRecorder
	mu          sync.Mutex
	read, write time.Time
	changed     chan struct{}
}

func (d *deadlines) set(to *time.Time, t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	*to = t
	if !d.read.IsZero() && !d.write.IsZero() {
		select {
		case d.changed <- struct{}{}:
		default:
		}
	}
	return nil
}
func (d *deadlines) SetReadDeadline(t time.Time) error  { return d.set(&d.read, t) }
func (d *deadlines) SetWriteDeadline(t time.Time) error { return d.set(&d.write, t) }

// The listener gives each request 30 seconds. A transfer can take longer, until its access ends.
func TestAWSTransferOutlivesControlDeadline(t *testing.T) {
	soon := time.Now().Add(30 * time.Second)
	w := &deadlines{ResponseRecorder: httptest.NewRecorder(), read: soon, write: soon, changed: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stop := holdOpen(ctx, w)
	w.mu.Lock()
	if !w.read.IsZero() || !w.write.IsZero() {
		t.Errorf("deadlines during the transfer: %s, %s", w.read, w.write)
	}
	w.mu.Unlock()
	cancel()
	select {
	case <-w.changed:
	case <-time.After(5 * time.Second):
		t.Fatal("the end of the access does not interrupt the transfer")
	}
	stop()
	if w.read.After(time.Now()) || w.write.After(time.Now().Add(2*time.Second)) {
		t.Errorf("deadlines after the end: %s, %s", w.read, w.write)
	}
}

// A refused request does not become a question about the full role when it has an option that
// Baxter does not know. The decider would not see what the request is about.
func TestRefusedAWSRequestIsNotWidened(t *testing.T) {
	var asked atomic.Int32
	decider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		probability := 0.01
		if strings.Contains(string(body), aws.PermFull) {
			asked.Add(1)
			probability = 0.99
		}
		_, _ = io.WriteString(w, openAIApproveAtJSON("gpt-6-luna", probability))
	}))
	defer decider.Close()
	issuer := stsfake.NewServer(t, time.Now, func(*http.Request, stsfake.Call) bool { return true })
	var sent atomic.Int32
	provider := awsRoundTrip(func(*http.Request) (*http.Response, error) {
		sent.Add(1)
		return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
	})
	cfg := intentTestConfig(t, decider.URL+"/v1/decisions")
	cfg.AWS = aws.Config{RoleARN: "arn:aws:iam::123456789012:role/some", FullRoleARN: "arn:aws:iam::123456789012:role/all", Region: "us-east-1",
		STSEndpointURL: issuer.URL, AccessKeyID: "test-issuer", SecretAccessKey: secret.New("test-issuer-key")}
	cfg.CredentialGroups["aws"] = []string{aws.PermFull, "aws:s3:DeleteObject us-east-1@arn:aws:s3:::secret-bucket/*"}
	cfg.Access["aws"] = &config.AccessEntry{Principals: []string{"user:alice"}, Auto: true}
	m, _, _ := newIntentTestManager(t, cfg, decider.Client(), nil)
	peer, id := enrollTestPeer(t, m)
	intent, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Look after the AWS account"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, intent.RequestID, "alice")
	h := m.AgentHandler(map[string]AgentOperation{aws.ProxyRoute: m.AWSOperation(provider)})
	request := func(method, path string, header ...string) int {
		r := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+aws.ProxyRoute+path, nil)
		if len(header) > 0 {
			r.Header.Set(header[0], header[1])
		}
		r.TLS = peer.TLS
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	const object = "s3/us-east-1/secret-bucket/crown-jewel"
	for name, code := range map[string]int{
		"as it is":       request("DELETE", object),
		"unknown header": request("DELETE", object, "X-Amz-Request-Payer", "requester"),
		"unknown query":  request("DELETE", object+"?x=1"),
	} {
		if code != http.StatusForbidden {
			t.Errorf("%s: HTTP %d", name, code)
		}
	}
	if asked.Load() != 0 || sent.Load() != 0 {
		t.Errorf("asked %d times about the full role, sent %d requests", asked.Load(), sent.Load())
	}
	// A service without scoped actions can only use the full role, so that is the question.
	if code := request("GET", "iam/us-east-1/"); code != http.StatusNoContent || asked.Load() != 1 {
		t.Errorf("another service: HTTP %d, asked %d times", code, asked.Load())
	}
}

func TestAWSBodyTime(t *testing.T) {
	if got := awsBodyTime(aws.MaxBody); got < 4*time.Minute || got > 6*time.Minute {
		t.Errorf("time for the largest body: %s", got)
	}
}

// An agent without any access cannot fill the memory with requests that it does not finish. One
// that is admitted gets the time for a large body, and then for its transfer.
func TestAWSRequestLimits(t *testing.T) {
	issuer := stsfake.NewServer(t, time.Now, func(*http.Request, stsfake.Call) bool { return true })
	cfg := concConfig(t)
	cfg.AWS = aws.Config{RoleARN: "arn:aws:iam::123456789012:role/fixture", Region: "us-east-1",
		STSEndpointURL: issuer.URL, AccessKeyID: "test-issuer", SecretAccessKey: secret.New("test-issuer-key")}
	cfg.CredentialGroups["reports"] = []string{"aws:s3:GetObject us-east-1@arn:aws:s3:::example-bucket/*"}
	cfg.Access["reports"] = &config.AccessEntry{None: true}
	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	var w *deadlines
	provider := awsRoundTrip(func(*http.Request) (*http.Response, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if !w.read.IsZero() || !w.write.IsZero() {
			t.Errorf("deadlines during the transfer: %s, %s", w.read, w.write)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("x"))}, nil
	})
	h := m.AgentHandler(map[string]AgentOperation{aws.ProxyRoute: m.AWSOperation(provider)})
	send := func(method, path string, body io.Reader, size int64) *deadlines {
		r := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+aws.ProxyRoute+path, body)
		r.ContentLength, r.TLS = size, peer.TLS
		r.Header.Set("Content-Type", "application/json")
		soon := time.Now().Add(30 * time.Second)
		out := &deadlines{ResponseRecorder: httptest.NewRecorder(), read: soon, write: soon, changed: make(chan struct{}, 1)}
		w = out
		h.ServeHTTP(out, r)
		return out
	}
	if got := send("GET", "s3/us-east-1/example-bucket/a", nil, 0); got.Code != http.StatusOK {
		t.Fatalf("HTTP %d", got.Code)
	}
	const update = "lambda/us-east-1/2015-03-31/functions/worker/code"
	// Without a length, only a small body is read.
	for _, body := range []string{"", strings.Repeat(" ", unknownAWSBodyBytes+1)} {
		if got := send("PUT", update, strings.NewReader(body), -1); got.Code != http.StatusBadRequest {
			t.Errorf("%d bytes without a length: HTTP %d", len(body), got.Code)
		}
	}
	const list = "lambda/us-east-1/2015-03-31/functions"
	// A body where there must be none is refused at its first byte. The connection stays open,
	// but the memory is given back.
	var refused sync.WaitGroup
	for range 4 {
		pr, pw := io.Pipe()
		defer pw.Close()
		refused.Go(func() {
			r := httptest.NewRequestWithContext(t.Context(), "GET", enrolled.Origin+aws.ProxyRoute+list, pr)
			r.ContentLength, r.TLS = -1, peer.TLS
			h.ServeHTTP(httptest.NewRecorder(), r)
		})
		_, _ = pw.Write([]byte(" "))
	}
	refused.Wait()
	var stuck []*io.PipeWriter
	done := make(chan *deadlines)
	for range 2 {
		pr, pw := io.Pipe()
		stuck = append(stuck, pw)
		go func() { done <- send("PUT", update, pr, aws.MaxBody) }()
		_, _ = pw.Write([]byte("{")) // Baxter has started to read it
	}
	if got := send("PUT", update, strings.NewReader("{}"), 2); got.Code != http.StatusServiceUnavailable {
		t.Errorf("a third body: HTTP %d", got.Code)
	}
	for _, pw := range stuck {
		_ = pw.Close()
	}
	for range stuck {
		got := <-done
		if got.read.Before(time.Now().Add(4 * time.Minute)) {
			t.Errorf("a large body only has until %s", got.read)
		}
	}
	if got := send("PUT", update, strings.NewReader("{}"), 2); got.Code == http.StatusServiceUnavailable {
		t.Error("the memory was not given back")
	}
}

// Over the limit for decisions, an AWS client has to try again. It would give up on a refusal.
func TestAWSDecisionLimit(t *testing.T) {
	judge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, openAIApproveAtJSON("gpt-6-luna", 0.99))
	}))
	defer judge.Close()
	issuer := stsfake.NewServer(t, time.Now, func(*http.Request, stsfake.Call) bool { return true })
	provider := awsRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
	})
	cfg := intentTestConfig(t, judge.URL+"/v1/decisions")
	limit := 1
	cfg.Decider.MaxCallsPerMinute = &limit
	cfg.AWS = aws.Config{RoleARN: "arn:aws:iam::123456789012:role/some", Region: "us-east-1",
		STSEndpointURL: issuer.URL, AccessKeyID: "test-issuer", SecretAccessKey: secret.New("test-issuer-key")}
	cfg.CredentialGroups["aws"] = []string{"aws:s3:GetObject us-east-1@arn:aws:s3:::example-bucket/*"}
	cfg.Access["aws"] = &config.AccessEntry{Principals: []string{"user:alice"}, Auto: true}
	m, _, _ := newIntentTestManager(t, cfg, judge.Client(), nil)
	peer, id := enrollTestPeer(t, m)
	intent, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read all reports in example-bucket: example-bucket/one and example-bucket/two"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, intent.RequestID, "alice")
	h := m.AgentHandler(map[string]AgentOperation{aws.ProxyRoute: m.AWSOperation(provider)})
	get := func(name string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+aws.ProxyRoute+"s3/us-east-1/example-bucket/"+name, nil)
		r.TLS = peer.TLS
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := get("one"); w.Code != http.StatusOK {
		t.Fatalf("within the limit: HTTP %d %s", w.Code, w.Body)
	}
	if w := get("two"); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" ||
		!strings.Contains(w.Body.String(), "<Code>ThrottlingException</Code>") {
		t.Errorf("over the limit: HTTP %d %v %s", w.Code, w.Header(), w.Body)
	}
	if w := get("one"); w.Code != http.StatusOK {
		t.Errorf("what is decided already: HTTP %d", w.Code)
	}
}

// A policy decides about each request to a service without scoped actions. It reaches the full role
// only for that request.
func TestAWSPolicyForAnyService(t *testing.T) {
	issuer := stsfake.NewServer(t, time.Now, func(*http.Request, stsfake.Call) bool { return true })
	var sent []string
	provider := awsRoundTrip(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.Header.Get("X-Amz-Target")+r.URL.Path)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
	})
	cfg := intentTestConfig(t, "https://model.invalid/v1/decisions")
	cfg.Decider = nil
	cfg.AWS = aws.Config{RoleARN: "arn:aws:iam::123456789012:role/some", FullRoleARN: "arn:aws:iam::123456789012:role/all", Region: "us-east-1",
		STSEndpointURL: issuer.URL, AccessKeyID: "test-issuer", SecretAccessKey: secret.New("test-issuer-key")}
	cfg.CredentialGroups["aws"] = []string{aws.PermFull}
	cfg.Access = map[string]*config.AccessEntry{"aws": {Principals: []string{"user:alice"}}, config.BuiltinPermRevoke: {Principals: []string{"user:alice"}}}
	m, _, _ := newIntentTestManager(t, cfg, http.DefaultClient, nil)
	peer, id := enrollTestPeer(t, m)
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("aws.api", "dynamodb", "us-east-1", "POST", "/", "GetItem").
allow() :- request("aws.api", "cloudfront", _, "GET").
allow() :- request("aws.api", S, _, "DELETE"), S != "cloudfront".`})
	h := m.AgentHandler(map[string]AgentOperation{aws.ProxyRoute: m.AWSOperation(provider)})
	for _, tc := range []struct {
		method, path, target string
		want                 int
	}{
		{"POST", "dynamodb/us-east-1/", "DynamoDB_20120810.GetItem", http.StatusOK},
		{"POST", "dynamodb/us-east-1/", "DynamoDB_20120810.DeleteTable", http.StatusForbidden},
		{"POST", "dynamodb/eu-west-1/", "DynamoDB_20120810.GetItem", http.StatusForbidden},
		{"POST", "dynamodb/us-east-1/", "", http.StatusForbidden},
		{"GET", "cloudfront/us-east-1/2020-05-31/distribution?Marker=x", "", http.StatusOK},
		{"DELETE", "cloudfront/us-east-1/2020-05-31/distribution/E1", "", http.StatusForbidden},
		// For S3, Baxter has actions. A request with an option that it does not know is no way around them.
		{"DELETE", "s3/us-east-1/bucket/key?x=1", "", http.StatusForbidden},
	} {
		r := httptest.NewRequestWithContext(t.Context(), tc.method, enrolled.Origin+aws.ProxyRoute+tc.path, nil)
		if tc.target != "" {
			r.Header.Set("X-Amz-Target", tc.target)
		}
		r.TLS = peer.TLS
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s %s: HTTP %d, want %d", tc.method, tc.path, tc.target, w.Code, tc.want)
		}
	}
	if len(sent) != 2 {
		t.Errorf("sent %q", sent)
	}
}
