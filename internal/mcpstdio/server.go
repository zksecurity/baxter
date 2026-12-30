// Package mcpstdio is the MCP server that a coding agent starts with "bx mcp <server>". It
// speaks the stdio transport and answers everything itself except the tools, for which it asks
// a Backend. No message, version, capability or metadata of a client goes any further.
package mcpstdio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/mcpproxy/mcpwire"
	"github.com/zksecurity/baxter/internal/strictjson"
)

// Modern is the revision without a handshake: each request has its version.
const Modern = "2026-07-28"

// legacyVersions start with initialize. A client that asks for another one gets the first,
// and has to end if it does not know it.
var legacyVersions = []string{"2025-11-25", "2025-06-18"}

// Backend lists and calls the tools of one server. An error is shown to the agent.
type Backend interface {
	List(context.Context) ([]mcpwire.Tool, error)
	Call(ctx context.Context, tool string, arguments jsontext.Value) (*mcpwire.Result, error)
}

const (
	maxLine     = 2 * mcpwire.MaxRequest
	maxInFlight = 16
	// drainTime lets calls finish after the client closed its side.
	drainTime = 5 * time.Second

	codeParse          = -32700
	codeInvalidRequest = -32600
	codeNoMethod       = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
	codeVersion        = -32022

	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo   = "io.modelcontextprotocol/serverInfo"
)

const instructions = "Baxter checks each tool call against the policy for this agent, and holds the credential. " +
	"If it denies a call, follow what the message says and do not look for another way."

// Server is one stdio connection.
type Server struct {
	Backend Backend
	Name    string // of the configured MCP server
	Version string // of bx

	out    io.Writer
	outMu  sync.Mutex
	outErr error

	mu       sync.Mutex
	inFlight map[string]context.CancelFunc // by the JSON of the ID
	legacy   string                        // the version that initialize agreed on
}

type message struct {
	Version string         `json:"jsonrpc"`
	ID      jsontext.Value `json:"id"`
	Method  *string        `json:"method"`
	Params  jsontext.Value `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitzero"`
}

type reply struct {
	Version string         `json:"jsonrpc"`
	ID      jsontext.Value `json:"id,omitzero"`
	Result  any            `json:"result,omitzero"`
	Error   *rpcError      `json:"error,omitzero"`
}

type fields = map[string]any

// Serve answers until in ends or ctx is done.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	s.out, s.inFlight = out, map[string]context.CancelFunc{}
	type input struct {
		line []byte
		err  error
	}
	lines := make(chan input)
	go func() { // a read of stdin cannot be interrupted
		r := bufio.NewReaderSize(in, 64<<10)
		for {
			line, err := readLine(r)
			select {
			case lines <- input{line, err}:
			case <-ctx.Done():
				return
			}
			if err != nil && !errors.Is(err, errLongLine) {
				return
			}
		}
	}()
	var calls sync.WaitGroup
	defer calls.Wait()
	defer cancel() // it comes before the wait
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case next := <-lines:
			switch {
			case errors.Is(next.err, errLongLine):
				s.fail(nil, codeParse, "The message is too large.", nil)
			case len(strictjson.TrimWhitespace(next.line)) > 0:
				s.handle(ctx, &calls, next.line)
			}
			if err := s.writeError(); err != nil {
				return err
			}
			if next.err == nil || errors.Is(next.err, errLongLine) {
				continue
			}
			done := make(chan struct{})
			go func() { calls.Wait(); close(done) }()
			select {
			case <-done:
			case <-ctx.Done():
			case <-time.After(drainTime):
			}
			if errors.Is(next.err, io.EOF) {
				return s.writeError()
			}
			return next.err
		}
	}
}

var errLongLine = errors.New("line too long")

// readLine returns a line, also the last one without an end. It skips one that is too long.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	long := false
	for {
		part, err := r.ReadSlice('\n')
		if long = long || len(line)+len(part) > maxLine; long {
			line = nil
		} else {
			line = append(line, part...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if long && err == nil {
			err = errLongLine
		}
		return line, err
	}
}

func (s *Server) handle(ctx context.Context, calls *sync.WaitGroup, line []byte) {
	var m message
	if raw := strictjson.TrimWhitespace(line); !jsontext.Value(raw).IsValid() {
		s.fail(nil, codeParse, "The message is not valid JSON.", nil)
		return
	} else if raw[0] != '{' || strictjson.Unmarshal(raw, &m) != nil || m.Version != "2.0" {
		// Such as a batch, which these versions do not have.
		s.fail(nil, codeInvalidRequest, "The message is not one JSON-RPC 2.0 request.", nil)
		return
	}
	if m.Method == nil {
		return // a response, although nothing was asked
	}
	if m.ID == nil {
		s.notified(*m.Method, m.Params)
		return
	}
	if !validID(m.ID) {
		s.fail(nil, codeInvalidRequest, "The ID must be a string or an integer.", nil)
		return
	}
	_ = m.ID.Canonicalize()
	params, meta, ok := readParams(m.Params)
	if !ok {
		s.fail(m.ID, codeInvalidParams, "The params must be an object.", nil)
		return
	}
	modern, problem := s.era(*m.Method, meta)
	if problem != nil {
		s.write(reply{Version: "2.0", ID: m.ID, Error: problem})
		return
	}
	switch *m.Method {
	case "tools/list", "tools/call":
	default:
		result, problem := s.local(*m.Method, params, modern)
		s.answer(m.ID, result, problem, modern)
		return
	}
	// The access or the server can take minutes, and other messages must get through.
	callCtx, cancel := context.WithCancel(ctx)
	id := string(m.ID)
	s.mu.Lock()
	_, used := s.inFlight[id]
	full := len(s.inFlight) >= maxInFlight
	if !used && !full {
		s.inFlight[id] = cancel
	}
	s.mu.Unlock()
	if used || full {
		cancel()
		text := "Another request with this ID is still running."
		if !used {
			text = "Too many requests at once. Wait for one to finish."
		}
		s.fail(m.ID, codeInvalidRequest, text, nil)
		return
	}
	calls.Go(func() {
		defer cancel()
		var result fields
		var problem *rpcError
		if *m.Method == "tools/list" {
			result, problem = s.list(callCtx, params)
		} else {
			result, problem = s.call(callCtx, params)
		}
		s.mu.Lock()
		delete(s.inFlight, id)
		s.mu.Unlock()
		if callCtx.Err() == nil { // a cancelled request has no answer
			s.answer(m.ID, result, problem, modern)
		}
	})
}

// notified handles a message without an answer.
func (s *Server) notified(method string, raw jsontext.Value) {
	if method != "notifications/cancelled" {
		return // such as notifications/initialized, which changes nothing here
	}
	var p struct {
		ID jsontext.Value `json:"requestId"`
	}
	if strictjson.Unmarshal(raw, &p) != nil || !validID(p.ID) || p.ID.Canonicalize() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cancel := s.inFlight[string(p.ID)]; cancel != nil {
		cancel()
	}
}

func validID(id jsontext.Value) bool {
	switch id.Kind() {
	case jsontext.KindString:
		return len(id) <= 1024
	case jsontext.KindNumber:
		n, err := strconv.ParseInt(string(id), 10, 64)
		return err == nil && n >= -(1<<53-1) && n <= 1<<53-1
	}
	return false
}

// readParams separates the metadata. Only the protocol version in it means something to bx,
// and it goes no further. Missing params are the same as none.
func readParams(raw jsontext.Value) (params, meta map[string]jsontext.Value, ok bool) {
	if raw == nil || raw.Kind() == jsontext.KindNull {
		return nil, nil, true
	}
	if strictjson.Unmarshal(raw, &params) != nil || params == nil {
		return nil, nil, false
	}
	if m, has := params["_meta"]; has && (strictjson.Unmarshal(m, &meta) != nil || meta == nil) {
		return nil, nil, false
	}
	delete(params, "_meta")
	return params, meta, true
}

// era tells the two kinds of clients apart. The version only decides how bx answers.
func (s *Server) era(method string, meta map[string]jsontext.Value) (modern bool, problem *rpcError) {
	raw, has := meta[metaVersion]
	if !has {
		s.mu.Lock()
		legacy := s.legacy
		s.mu.Unlock()
		if legacy != "" || method == "initialize" || method == "ping" {
			return false, nil
		}
		if method == "server/discover" {
			return false, &rpcError{Code: codeInvalidParams, Message: "The request has no " + metaVersion + " in _meta."}
		}
		return false, &rpcError{Code: codeInvalidRequest, Message: "Send initialize first, or give " + metaVersion + " in _meta."}
	}
	var version string
	if strictjson.Unmarshal(raw, &version) != nil {
		return false, &rpcError{Code: codeInvalidParams, Message: metaVersion + " must be a string."}
	}
	if version != Modern {
		return false, &rpcError{Code: codeVersion, Message: "Unsupported protocol version", Data: fields{"supported": versions(), "requested": version}}
	}
	if meta[metaCapabilities].Kind() != jsontext.KindBeginObject {
		return false, &rpcError{Code: codeInvalidParams, Message: "The request has no " + metaCapabilities + " in _meta."}
	}
	return true, nil
}

func versions() []string { return append([]string{Modern}, legacyVersions...) }

// local answers what needs no access. So a client can start before Baxter is asked anything.
func (s *Server) local(method string, params map[string]jsontext.Value, modern bool) (fields, *rpcError) {
	switch {
	case method == "initialize" && !modern:
		var version string
		if strictjson.Unmarshal(params["protocolVersion"], &version) != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: "initialize needs a protocolVersion."}
		}
		if !slices.Contains(legacyVersions, version) {
			version = legacyVersions[0]
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.legacy != "" {
			return nil, &rpcError{Code: codeInvalidRequest, Message: "The connection is already initialized."}
		}
		s.legacy = version
		return fields{"protocolVersion": version, "capabilities": fields{"tools": fields{}}, "serverInfo": s.info(), "instructions": instructions}, nil
	case method == "ping" && !modern:
		return fields{}, nil
	case method == "server/discover" && modern:
		return fields{"supportedVersions": versions(), "capabilities": fields{"tools": fields{}}, "instructions": instructions,
			"ttlMs": 3600000, "cacheScope": "private"}, nil
	}
	return nil, &rpcError{Code: codeNoMethod, Message: "bx mcp does not support this method. It has tools/list and tools/call only."}
}

func (s *Server) info() fields { return fields{"name": "baxter-" + s.Name, "version": s.Version} }

func (s *Server) list(ctx context.Context, params map[string]jsontext.Value) (fields, *rpcError) {
	if len(params) > 0 {
		return nil, &rpcError{Code: codeInvalidParams, Message: "tools/list has one page and takes no cursor."}
	}
	tools, err := s.Backend.List(ctx)
	if err != nil {
		return nil, &rpcError{Code: codeInternal, Message: err.Error()}
	}
	if tools == nil {
		tools = []mcpwire.Tool{}
	}
	// The access can end at any time, so nothing is kept.
	return fields{"tools": tools, "ttlMs": 0, "cacheScope": "private"}, nil
}

func (s *Server) call(ctx context.Context, params map[string]jsontext.Value) (fields, *rpcError) {
	for _, name := range slices.Sorted(maps.Keys(params)) {
		if name != "name" && name != "arguments" { // such as task, inputResponses or requestState
			return nil, &rpcError{Code: codeInvalidParams, Message: "bx mcp does not support this param of tools/call: " + strconv.QuoteToASCII(name)}
		}
	}
	var name string
	if strictjson.Unmarshal(params["name"], &name) != nil {
		return nil, &rpcError{Code: codeInvalidParams, Message: "tools/call needs the name of a tool."}
	}
	arguments, has := params["arguments"]
	if has && arguments.Kind() != jsontext.KindBeginObject {
		return nil, &rpcError{Code: codeInvalidParams, Message: "The arguments of a tool must be an object."}
	}
	result, err := s.Backend.Call(ctx, name, arguments)
	if err != nil {
		// As a result, so that the model reads why and what it can do.
		return fields{"content": []fields{{"type": "text", "text": err.Error()}}, "isError": true}, nil
	}
	out := fields{"content": result.Content, "isError": result.IsError}
	if len(result.StructuredContent) > 0 {
		out["structuredContent"] = result.StructuredContent
	}
	return out, nil
}

func (s *Server) answer(id jsontext.Value, result fields, problem *rpcError, modern bool) {
	if problem != nil {
		s.write(reply{Version: "2.0", ID: id, Error: problem})
		return
	}
	if modern {
		result["resultType"] = "complete"
		result["_meta"] = fields{metaServerInfo: s.info()}
	}
	s.write(reply{Version: "2.0", ID: id, Result: result})
}

func (s *Server) fail(id jsontext.Value, code int, text string, data any) {
	s.write(reply{Version: "2.0", ID: id, Error: &rpcError{Code: code, Message: text, Data: data}})
}

func (s *Server) write(r reply) {
	line, err := strictjson.Marshal(r, jsonv2.Deterministic(true), jsontext.Multiline(false))
	if err != nil || bytes.ContainsRune(line, '\n') {
		line, _ = strictjson.Marshal(reply{Version: "2.0", ID: r.ID, Error: &rpcError{Code: codeInternal, Message: "bx could not write the result."}})
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if s.outErr == nil {
		_, s.outErr = s.out.Write(append(line, '\n'))
	}
}

func (s *Server) writeError() error {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	return s.outErr
}
