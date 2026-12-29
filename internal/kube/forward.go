package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/buildinfo"
)

// Transports keeps the connections to the clusters. New makes one that verifies
// HTTPS with the given CA, or else with the system roots.
type Transports struct {
	New func(caPEM string) (*http.Transport, error)

	mu     sync.Mutex
	byEdge map[edge]*http.Transport
}

// edge is what a connection was verified against.
type edge struct{ origin, ca string }

// headerTime is how long the API server may take to begin an answer. It ends
// requests itself after a minute, other than those that stream.
const headerTime = 90 * time.Second

func (t *Transports) of(c ClusterConfig) (*http.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := edge{c.Origin, c.CA}
	if tr := t.byEdge[key]; tr != nil {
		return tr, nil
	}
	tr, err := t.New(c.CA)
	if err != nil {
		return nil, err
	}
	tr.ResponseHeaderTimeout = headerTime
	if t.byEdge == nil {
		t.byEdge = map[edge]*http.Transport{}
	}
	t.byEdge[key] = tr
	return tr, nil
}

// Reset drops the idle connections, such as after a change of the configuration.
func (t *Transports) Reset() {
	t.mu.Lock()
	old := t.byEdge
	t.byEdge = nil
	t.mu.Unlock()
	for _, tr := range old {
		tr.CloseIdleConnections()
	}
}

// responseHeaders are those that kubectl uses. The others can describe the cluster
// and Baxter's connection to it.
var responseHeaders = []string{"Content-Type", "Content-Encoding", "Content-Length", "Etag", "Last-Modified", "Vary", "Warning", "Retry-After"}

const accessEnded = "Baxter access ended."

// Forward sends a call to its cluster with Baxter's credential. RoundTrip never
// follows a redirect. It returns the status that the agent got.
func (t *Transports) Forward(ctx context.Context, w http.ResponseWriter, cluster ClusterConfig, c *Call) int {
	tr, err := t.of(cluster)
	if err != nil {
		return WriteError(w, http.StatusBadGateway, "Baxter could not connect to this cluster.")
	}
	target := cluster.Origin + c.path
	if c.query != "" {
		target += "?" + c.query
	}
	var body io.Reader
	if len(c.body) > 0 {
		body = bytes.NewReader(c.body)
	}
	req, err := http.NewRequestWithContext(ctx, c.method, target, body)
	if err != nil {
		return WriteError(w, http.StatusBadGateway, "Baxter could not connect to this cluster.")
	}
	req.Header = c.header.Clone()
	req.Header.Set("Authorization", "Bearer "+cluster.Token.Reveal())
	req.Header.Set("User-Agent", "baxter/"+buildinfo.Version)
	if ctx.Err() != nil {
		return WriteError(w, http.StatusForbidden, accessEnded)
	}
	resp, err := tr.RoundTrip(req)
	if err == nil {
		defer resp.Body.Close()
	}
	switch {
	case ctx.Err() != nil:
		return WriteError(w, http.StatusForbidden, accessEnded)
	case err != nil:
		message := "Baxter could not reach this cluster."
		if !Reads(c.Checks[0].Verb) && !c.Checks[0].Discovery {
			message += " The change may or may not have been made."
		}
		return WriteError(w, http.StatusBadGateway, message)
	case resp.StatusCode == http.StatusUnauthorized:
		// kubectl would ask the agent to log in.
		return WriteError(w, http.StatusBadGateway, "The cluster does not accept Baxter's credential. Tell the operator.")
	case resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified:
		return WriteError(w, http.StatusBadGateway, "The cluster answered with a redirect or an upgrade, which Baxter does not follow.")
	}
	for _, name := range responseHeaders {
		for _, value := range resp.Header.Values(name) {
			w.Header().Add(name, value)
		}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(resp.StatusCode)
	var out io.Writer = w
	if c.stream {
		live := flushed{w, http.NewResponseController(w)}
		_ = live.rc.Flush()
		out = live
	}
	if _, err := io.Copy(out, liveReader{ctx, resp.Body}); err != nil {
		panic(http.ErrAbortHandler) // the agent must not take it for the end
	}
	return resp.StatusCode
}

// flushed passes on each event of a watch or line of a log at once.
type flushed struct {
	io.Writer
	rc *http.ResponseController
}

func (f flushed) Write(p []byte) (int, error) {
	n, err := f.Writer.Write(p)
	if err == nil {
		err = f.rc.Flush()
	}
	return n, err
}

// liveReader gives nothing more once ctx has ended, also not what the transport
// had already received.
type liveReader struct {
	ctx context.Context
	io.Reader
}

func (r liveReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if ended := r.ctx.Err(); ended != nil {
		return 0, ended
	}
	return n, err
}

// WriteError answers in the shape of the API server, so that kubectl prints the
// message. The message must be safe for the agent.
func WriteError(w http.ResponseWriter, status int, message string) int {
	type object struct{}
	body, err := json.Marshal(struct {
		Kind       string `json:"kind"`
		APIVersion string `json:"apiVersion"`
		Metadata   object `json:"metadata"`
		Status     string `json:"status"`
		Message    string `json:"message"`
		Reason     string `json:"reason"`
		Code       int    `json:"code"`
	}{"Status", "v1", object{}, "Failure", message, reasons[status], status})
	if err != nil {
		panic(err) // fixed field types; cannot fail
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
	return status
}

// WriteThrottled asks the client to try again later, which kubectl does by itself.
func WriteThrottled(w http.ResponseWriter, seconds int, message string) int {
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	return WriteError(w, http.StatusTooManyRequests, message)
}

// reasons are those of metav1.StatusReason.
var reasons = map[int]string{
	http.StatusBadRequest:            "BadRequest",
	http.StatusUnauthorized:          "Unauthorized",
	http.StatusForbidden:             "Forbidden",
	http.StatusRequestEntityTooLarge: "RequestEntityTooLarge",
	http.StatusUnsupportedMediaType:  "UnsupportedMediaType",
	http.StatusTooManyRequests:       "TooManyRequests",
	http.StatusServiceUnavailable:    "ServiceUnavailable",
	http.StatusBadGateway:            "InternalError",
}

// Rule returns the condition of a policy that covers one check, for advice.
func Rule(cluster string, r Request) string {
	args := []string{"k8s", cluster, r.Namespace, r.Verb, r.Resource}
	switch {
	case r.Discovery:
		args = []string{"k8s.discovery", cluster}
	case r.Namespace == "":
		args = []string{"k8s.cluster", cluster, r.Verb, r.Resource}
	}
	if r.Name != "" {
		args = append(args, r.Name)
	}
	for i, arg := range args {
		args[i] = strconv.Quote(arg)
	}
	return "request(" + strings.Join(args, ", ") + ")"
}
