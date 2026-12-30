// Package mcppolicy holds the configuration, permission names, targets and
// typed arguments of the MCP services that Baxter calls for agents. It is a
// leaf package, so that the policy evaluator and the gateway share it.
package mcppolicy

import (
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

// ServerConfig is one remote MCP server with the Streamable HTTP transport. An
// agent only ever names it: the URL and the credential stay in Baxter.
type ServerConfig struct {
	URL         string `yaml:"url"`
	Description string `yaml:"description,omitempty"`
	// Tools are the only ones that agents can see or call, whatever the server offers
	// and a policy allows.
	Tools []string `yaml:"tools"`
	// Token is sent in the header that Inject describes. It is empty for a public server.
	Token  secret.String             `yaml:"token,omitempty"`
	Inject secretpolicy.InjectConfig `yaml:"inject,omitempty"`
	// CA replaces the system roots, and allows a private address.
	CA string `yaml:"ca,omitempty"`
}

const (
	maxServers = 64
	maxTools   = 256
	// minToken keeps the check for a credential in a response from matching ordinary text.
	minToken = 8
	maxToken = 8 << 10
	// defaultInject is how nearly all MCP servers take a token.
	defaultInject = "Authorization: Bearer {}"
)

var (
	serverName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// The MCP specification recommends exactly these names.
	toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

func ValidServerName(name string) bool { return serverName.MatchString(name) }
func ValidToolName(name string) bool   { return toolName.MatchString(name) }

// Validate checks the servers and writes defaults and canonical headers into the map.
func Validate(servers map[string]ServerConfig) error {
	fail := func(name, format string, args ...any) error {
		err := fmt.Errorf("config: mcp.%s%w", name, fmt.Errorf(format, args...))
		return cfgval.Check(err.Error(), err) // never has the value of a token
	}
	if len(servers) > maxServers {
		err := fmt.Errorf("config: mcp has more than %d servers", maxServers)
		return cfgval.Check(err.Error(), err)
	}
	for name, s := range servers {
		if !ValidServerName(name) {
			err := fmt.Errorf("config: invalid mcp server name %q", name)
			return cfgval.Check(err.Error(), err)
		}
		u, err := url.Parse(s.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || strings.ContainsAny(s.URL, "?#") {
			// A query often has a key. It would be in logs and errors.
			return fail(name, ".url must be an https://host[:port]/path URL without a query")
		}
		if len(s.Tools) == 0 {
			return fail(name, ".tools must list the tools that agents can use")
		}
		if len(s.Tools) > maxTools {
			return fail(name, ".tools has more than %d tools", maxTools)
		}
		for i, tool := range s.Tools {
			if !ValidToolName(tool) {
				return fail(name, ".tools has an invalid name %q", tool)
			}
			if slices.Contains(s.Tools[:i], tool) {
				return fail(name, ".tools has %q twice", tool)
			}
		}
		if s.CA != "" {
			if err := cfgval.ValidateCAPEM(s.CA); err != nil {
				return fail(name, ".ca: %w", err)
			}
		}
		if s.Token.IsEmpty() {
			if s.Inject.Header != "" {
				return fail(name, ".inject needs a token")
			}
			continue
		}
		token := s.Token.Reveal()
		if len(token) < minToken || len(token) > maxToken || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return fail(name, ".token must have %d to %d visible ASCII characters", minToken, maxToken)
		}
		if s.Inject.Header == "" {
			s.Inject.Header = defaultInject
		}
		header, format, err := secretpolicy.ParseInjectHeader(s.Inject.Header)
		if err != nil {
			return fail(name, ".inject.header: %w", err)
		}
		if protocolHeader(header) {
			return fail(name, ".inject.header cannot be %s: Baxter sets it itself", header)
		}
		s.Inject.Header = header + ": " + format
		servers[name] = s
	}
	return nil
}

func protocolHeader(name string) bool {
	name = strings.ToLower(name)
	return strings.HasPrefix(name, "mcp-") || strings.HasPrefix(name, "accept") || strings.HasPrefix(name, "content-") ||
		name == "origin" || name == "user-agent" || name == "last-event-id"
}

// Credential returns the header that authenticates Baxter. It is empty for a public server.
func (s ServerConfig) Credential() (name, value string) {
	if s.Token.IsEmpty() {
		return "", ""
	}
	name, format, _ := strings.Cut(s.Inject.Header, ": ")
	return name, strings.Replace(format, "{}", s.Token.Reveal(), 1)
}

// Allows reports whether the operator lets agents use this tool.
func (s ServerConfig) Allows(tool string) bool { return slices.Contains(s.Tools, tool) }

// Same reports whether both reach the same server with the same credential and tools.
func (s ServerConfig) Same(other ServerConfig) bool {
	return !s.ReachChanged(other) && s.Token.Equal(other.Token) && s.Inject == other.Inject && s.CA == other.CA
}

// ReachChanged reports whether an approval for this server would now be for something else. A
// new token for the same server is no such change.
func (s ServerConfig) ReachChanged(other ServerConfig) bool {
	return s.URL != other.URL || !reflect.DeepEqual(s.Tools, other.Tools)
}

// CredentialSummaries returns a row for each token, without its value.
func CredentialSummaries(servers map[string]ServerConfig, loadedAt time.Time) []cfgval.CredentialSummary {
	var out []cfgval.CredentialSummary
	for name, s := range servers {
		if !s.Token.IsEmpty() {
			out = append(out, cfgval.CredentialSummary{Name: UsageName(name), Type: "mcp-server-token", LoadedAt: loadedAt})
		}
	}
	return out
}

// UsageName is the name of the token of a server where Baxter lists its credentials.
func UsageName(server string) string { return "mcp:" + server }
