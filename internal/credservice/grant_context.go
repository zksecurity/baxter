package credservice

import (
	"context"
	"sync"
)

// grantContext is the context of a grant, a bearer or an intent. Its cancel
// function returns only after everything bound with OnGrantEnd was cancelled
// too. context.AfterFunc cannot promise that: it uses a new goroutine.
type grantContext struct {
	context.Context

	// mu is taken with the core lock held. Bound functions run under both,
	// so they may only cancel contexts.
	mu    sync.Mutex
	bound map[*func()]struct{}
}

func newGrantContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	g := &grantContext{Context: ctx, bound: make(map[*func()]struct{})}
	return g, func() {
		cancel()
		g.mu.Lock()
		defer g.mu.Unlock()
		for end := range g.bound {
			(*end)()
		}
		clear(g.bound)
	}
}

// hasBoundRequests reports whether a request is bound to a grant's context.
func hasBoundRequests(ctx context.Context) bool {
	g, ok := ctx.(*grantContext)
	if !ok {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.bound) > 0
}

// OnGrantEnd calls end when grantCtx, a context from an authorization, ends:
// before the revoke returns, or at once if it has already ended. end runs
// under locks and may only look at contexts and cancel them. Once stop has
// returned, end is not running and will not run. Only the cancel function of
// the grant does this: the end of its session has to call it for each grant.
// For a context that is not from this package, end runs in its own goroutine,
// maybe still after stop.
func OnGrantEnd(grantCtx context.Context, end func()) (stop func()) {
	g, ok := grantCtx.(*grantContext)
	if !ok {
		if grantCtx.Err() != nil {
			end()
			return func() {}
		}
		stop := context.AfterFunc(grantCtx, end)
		return func() { stop() }
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Err() != nil {
		end()
		return func() {}
	}
	g.bound[&end] = struct{}{}
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.bound, &end)
	}
}

// BindContext derives the context of an upstream request from parent and from
// the contexts of every grant that the request needs. When one of them is
// revoked, it is cancelled before the revoke returns. Look at it last, right
// before sending, as http.Transport does: then nothing is sent for a grant
// whose revoke has already returned. context.Cause then reports
// ErrAccessDenied; a cancelled parent keeps its own cause.
func BindContext(parent context.Context, grantCtxs ...context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(parent)
	var stops []func()
	for _, grantCtx := range grantCtxs {
		if grantCtx != nil {
			stops = append(stops, OnGrantEnd(grantCtx, func() { cancel(ErrAccessDenied) }))
		}
	}
	return ctx, func() {
		cancel(nil)
		for _, stop := range stops {
			stop()
		}
	}
}
