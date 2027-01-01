package credservice

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/auditlog/logpolicy"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/gwcompat"
)

const routeLogs = "/gw/v1/logs"

// errLogsReadLimit refuses a logs read while the same identity has one in
// progress. A transfer may last up to enrollproto.LogsTransferTimeout, so
// without this one identity could hold many full windows at once.
var errLogsReadLimit = errors.New("a Baxter log read is already in progress for this identity")

// acquireLogsRead takes the identity's single logs-transfer slot. The returned
// function releases it.
func (c *memoryCore) acquireLogsRead(identity Identity) (func(), error) {
	owner := identity.ID()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, busy := c.logReads[owner]; busy {
		return nil, errLogsReadLimit
	}
	c.logReads[owner] = struct{}{}
	return func() {
		c.mu.Lock()
		delete(c.logReads, owner)
		c.mu.Unlock()
	}, nil
}

// serveLogs checks the requested scope before reading any entries.
// The default window is seven days.
func (c *memoryCore) serveLogs(w http.ResponseWriter, r *http.Request, identity Identity, since, agent string) int {
	pair, err := logpolicy.ParsePair(logpolicy.PermLogs, agent)
	if err != nil {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidQuery, "Expected an agent ID.", nil)
	}
	ctx := r.Context()
	if gwcompat.Check(ctx) != nil {
		ctx = WithoutGrantActivity(ctx)
	}
	auth, err := c.Authorize(ctx, identity, pair)
	if err != nil {
		return c.writeLogsAuthError(w, identity, pair, err)
	}
	if gwcompat.Check(ctx) != nil {
		return gwcompat.Reject(w)
	}
	release, err := c.acquireLogsRead(identity)
	if err != nil {
		return writeOperationError(w, err)
	}
	defer release()

	span := auditlog.WindowSpan
	if since != "" {
		var ok bool
		if span, ok = grantval.ParseLifetime(since); !ok {
			return writeControlError(w, http.StatusBadRequest, errcode.InvalidQuery, "since must be a duration such as 6h or 30d, up to 365d.", nil)
		}
	}
	live, cancel := auth.BindContext(r.Context())
	defer cancel()
	window, err := c.log.ReadLogs(live, span, pair.Target.AgentID)
	if errors.Is(err, auditlog.ErrNotKept) {
		return writeControlError(w, http.StatusBadRequest, errcode.LogNotKept, "This Baxter keeps its log for seven days. Its operator can keep all of it with -log-dir.", nil)
	} else if err != nil {
		if live.Err() != nil {
			return c.writeLogsAuthError(w, identity, pair, ErrAccessDenied)
		}
		c.log.Error("log_file_read_failed", "reason", err.Error())
		return writeControlError(w, http.StatusInternalServerError, errcode.InternalError, "Baxter cannot read its log files.", nil)
	}
	defer window.Close()
	// Scope both the response and its metadata to the authorized target.
	args := []any{"agent_id", identity.AgentID(), "principal_id", identity.ID(), "client", auth.Client, "grant", auth.GrantID}
	if pair.Target.Kind == grants.TargetAgent {
		args = append(args, "log_agent_id", pair.Target.AgentID)
	}
	args = append(args, "truncated", window.Truncated)
	c.audit.emit(auditInfo, "gateway_logs_read_started", args...)

	// The grant or the enrollment may have ended while the read was logged.
	// Send nothing unless both are still live, and stop sending as soon as
	// the grant ends.
	fence := &agentOperationFence{identity: identity, auths: []*AuthorizationResult{auth}}
	if err := fence.check(); err != nil {
		return c.writeLogsAuthError(w, identity, pair, err)
	}
	// The window can hold more than the listener's ordinary write deadline
	// lets a slow link receive.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(enrollproto.LogsTransferTimeout))
	defer watchDelivery(live, w)()

	w.Header().Set("Content-Type", "application/x-ndjson")
	if window.Truncated {
		w.Header().Set(enrollproto.LogsTruncatedHeader, "true")
	}
	w.WriteHeader(http.StatusOK)
	// Each checks the live grant before every line. Count only writes
	// accepted by the HTTP server, without a separate pass over the log.
	var lines, written int
	var writeErr error
	err = window.Each(live, func(line []byte) error {
		n, err := w.Write(line)
		written += n
		if err == nil && n != len(line) {
			err = io.ErrShortWrite
		}
		if err == nil {
			lines++
		}
		writeErr = err
		return writeErr
	})
	if err != nil && writeErr == nil && live.Err() == nil {
		c.log.Error("log_file_read_failed", "reason", err.Error())
	}
	args = append(args, "lines", lines, "bytes", written, "complete", err == nil)
	c.audit.emit(auditInfo, "gateway_logs_read", args...)
	if err != nil {
		// Returning normally would signal a successful EOF, even if the
		// last write ended on a line boundary. Reset the HTTP stream.
		panic(http.ErrAbortHandler)
	}
	return http.StatusOK
}

// writeLogsAuthError answers a logs read whose authority is missing or ended.
// A missing grant names gateway:logs with the policy advice for it, like
// every other grant_missing denial.
func (c *memoryCore) writeLogsAuthError(w http.ResponseWriter, identity Identity, pair grants.Pair, err error) int {
	if errors.Is(err, ErrInvalidSession) && !errors.Is(err, errCertificateValidity) {
		// An enrolled identity without any grant has no authority slot.
		if check := identity.checkCurrent(); check == nil {
			err = ErrAccessDenied
		} else {
			err = check
		}
	}
	var missing *MissingGrantError
	if errors.As(err, &missing) && len(missing.Advice) > 0 {
		return writeControlProblem(w, http.StatusForbidden, apiProblem{Code: errcode.GrantMissing, Message: missing.Advice[0].Ask.Text(), Need: []GrantNeed{NeedFor(missing.Pair, missing.Advice[0])}})
	}
	if errors.Is(err, ErrAccessDenied) {
		c.mu.Lock()
		need := c.needLocked(identity.principal(), pair)
		c.unlock()
		return writeControlProblem(w, http.StatusForbidden, apiProblem{
			Code: errcode.GrantMissing, Message: "Reading Baxter's log needs the gateway:logs grant.",
			Need: []GrantNeed{need},
		})
	}
	return writeOperationError(w, err)
}
