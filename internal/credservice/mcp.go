package credservice

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/mcpproxy"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcppolicy"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcpwire"
	"github.com/zksecurity/baxter/internal/membudget"
	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	// mcpCallBytes is what one request can hold: the arguments, the response and its copy.
	mcpCallBytes    = mcpwire.MaxRequest + 3*mcpwire.MaxResponse
	maxAgentMCPUses = 8
	maxMCPUses      = 32
)

// MCPOperations serve the tools of the configured MCP servers on the authenticated agent
// endpoint. An agent names a server and a tool. It never has the URL or the credential.
func (m *Manager) MCPOperations(client *mcpproxy.Client) map[string]AgentOperation {
	uses := &membudget.Budget{Total: maxMCPUses * mcpCallBytes, PerAgent: maxAgentMCPUses * mcpCallBytes}
	return map[string]AgentOperation{
		mcpwire.RouteList: mcpOperation(uses, func(in mcpwire.ListRequest) (grants.Pair, string, error) {
			pair, err := mcppolicy.ParsePair(mcppolicy.PermList, in.Server)
			return pair, "", err
		}, func(ctx context.Context, name string, cfg mcppolicy.ServerConfig, _, _ string) (any, error) {
			tools, err := client.List(ctx, name, cfg)
			if tools == nil {
				tools = []mcpwire.Tool{}
			}
			return mcpwire.ListResponse{Tools: tools}, err
		}),
		mcpwire.RouteCall: mcpOperation(uses, func(in mcpwire.CallRequest) (grants.Pair, string, error) {
			pair, err := mcppolicy.ParsePair(mcppolicy.PermCall, in.Server+"/"+in.Tool)
			if err != nil {
				return pair, "", err
			}
			arguments, err := mcppolicy.Canonical(in.Arguments)
			return pair, arguments, err
		}, func(ctx context.Context, name string, cfg mcppolicy.ServerConfig, tool, arguments string) (any, error) {
			return client.Call(ctx, name, cfg, tool, arguments)
		}),
	}
}

// WithMCPCall binds a grant to exactly these canonical arguments. They are never empty, so
// no grant can be for every call of a tool.
func WithMCPCall(ctx context.Context, arguments string) context.Context {
	return context.WithValue(ctx, toolOperationKey{}, toolOperation{call: call{mcp: arguments}})
}

func mcpOperation[I any](uses *membudget.Budget, parse func(I) (grants.Pair, string, error),
	run func(ctx context.Context, server string, cfg mcppolicy.ServerConfig, tool, arguments string) (any, error),
) AgentOperation {
	return func(w http.ResponseWriter, r *http.Request, identity Identity) (status int) {
		if gwcompat.Check(r.Context()) != nil {
			return gwcompat.Reject(w)
		}
		use := uses.For(identity.ID())
		defer use.Release()
		if use.Grow(mcpCallBytes) != nil {
			return writeControlError(w, http.StatusTooManyRequests, errcode.LimitReached, "Too many MCP requests at once. Wait for one to finish.", nil)
		}
		var in I
		if status := readBoundedControlJSON(w, r, &in, mcpwire.MaxRequest, false); status != 0 {
			return status
		}
		pair, arguments, err := parse(in)
		if err != nil {
			return writeControlError(w, http.StatusBadRequest, errcode.InvalidToolCall, "Baxter refused this MCP request: "+err.Error()+".", nil)
		}
		c := identity.core
		var grantID string
		defer func() {
			c.mu.Lock()
			defer c.unlock()
			c.queueInfoLocked("mcp_request", "client", identity.Client(), "agent_id", identity.AgentID(), "principal_id", identity.ID(),
				"grant", grantID, "permission", pair.Permission, "target", pair.Target.String(), "status", status)
		}()

		ctx := r.Context()
		if pair.Permission == mcppolicy.PermCall {
			ctx = WithMCPCall(ctx, arguments)
		}
		auth, err := c.Authorize(ctx, identity, pair)
		if err != nil {
			return writeOperationError(w, err)
		}
		grantID = auth.GrantID
		// The wait for the server starts now. It ends with the grant or the certificate.
		ctx, cancel := context.WithDeadline(ctx, earliestDeadline(time.Now().Add(mcpwire.CallTimeout), identity.principal().NotAfter()))
		defer cancel()
		ctx, unbind := auth.BindContext(ctx)
		defer unbind()
		defer holdOpen(ctx, w)()

		fence := &agentOperationFence{identity: identity, auths: []*AuthorizationResult{auth}}
		cfg, configured, err := fence.mcpServer(pair.Target.MCPServer)
		if err != nil {
			return writeMCPEnded(w, err, "")
		}
		// Only who has access learns what is configured.
		if !configured || pair.Permission == mcppolicy.PermCall && !cfg.Allows(pair.Target.MCPTool) {
			return writeControlError(w, http.StatusBadRequest, errcode.InvalidToolCall, "The operator has not configured the MCP server or tool "+pair.Target.String()+".", nil)
		}
		out, err := run(ctx, pair.Target.MCPServer, cfg, pair.Target.MCPTool, arguments)
		// Nothing of the server is delivered once the access has ended, also no error.
		if ended := fence.check(); ended != nil {
			ran := ""
			if pair.Permission == mcppolicy.PermCall {
				ran = " The tool may have run."
			}
			return writeMCPEnded(w, ended, ran)
		}
		if err != nil {
			code, status, message := errcode.MCPServerFailed, http.StatusBadGateway, "The request to the MCP server failed."
			if problem, ok := errors.AsType[*mcpproxy.Error](err); ok {
				message = problem.Message
				if problem.Invalid {
					code, status = errcode.InvalidToolCall, http.StatusBadRequest
				}
			}
			return writeControlError(w, status, code, message, nil)
		}
		body, err := strictjson.Marshal(out)
		if err != nil {
			return writeControlError(w, http.StatusBadGateway, errcode.MCPServerFailed, "The MCP server sent an invalid response. The tool may have run.", nil)
		}
		return deliverJSON(ctx, w, body)
	}
}

// writeMCPEnded is for access that ended after it was given.
func writeMCPEnded(w http.ResponseWriter, err error, ran string) int {
	if errors.Is(err, ErrAccessDenied) {
		return writeControlError(w, http.StatusForbidden, errcode.PermissionDenied, "Baxter access ended during the request."+ran, nil)
	}
	return writeOperationError(w, err)
}

// mcpServer returns the configuration that the grants of f are for. Both are read under one
// lock, so a reload cannot come between them.
func (f *agentOperationFence) mcpServer(name string) (mcppolicy.ServerConfig, bool, error) {
	c := f.identity.core
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := f.checkLocked(); err != nil {
		return mcppolicy.ServerConfig{}, false, err
	}
	cfg, ok := c.cfg.MCP[name]
	if ok && !cfg.Token.IsEmpty() {
		c.usage.record(mcppolicy.UsageName(name), c.now().UTC())
	}
	return cfg, ok, nil
}
