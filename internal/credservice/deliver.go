package credservice

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

// watchDelivery interrupts a write to w that blocks when live ends, which is when the access
// behind the response does. Call stop before the handler returns.
func watchDelivery(live context.Context, w http.ResponseWriter) (stop func()) {
	rc := http.NewResponseController(w)
	done := make(chan struct{})
	cancel := context.AfterFunc(live, func() {
		defer close(done)
		_ = rc.SetWriteDeadline(time.Now())
	})
	return func() {
		// The watcher may have started. Once the handler returns, the server may release the
		// writer (HTTP/2 does), so a later call would touch freed state.
		if !cancel() {
			<-done
		}
	}
}

// deliverJSON sends body as long as live has not ended, and returns the status. The response has
// its length, so the client takes one that is cut off as a failure.
func deliverJSON(live context.Context, w http.ResponseWriter, body []byte) int {
	if live.Err() != nil {
		return writeOperationError(w, ErrAccessDenied)
	}
	defer watchDelivery(live, w)()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	const part = 16 << 10 // so that little is on its way when the access ends
	for len(body) > 0 && live.Err() == nil {
		n, err := w.Write(body[:min(part, len(body))])
		if err != nil {
			return http.StatusOK
		}
		body = body[n:]
	}
	_ = http.NewResponseController(w).Flush()
	return http.StatusOK
}
