package mcppolicy

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func TestValidate(t *testing.T) {
	const token = "a-secret-token"
	good := ServerConfig{URL: "https://mcp.example.com/mcp", Tools: []string{"a.b_c-D"}, Token: secret.New(token)}
	servers := map[string]ServerConfig{"tracker": good, "open": {URL: "https://mcp.example.com:8443/", Tools: []string{"a"}}}
	if err := Validate(servers); err != nil {
		t.Fatal(err)
	}
	if name, value := servers["tracker"].Credential(); name != "Authorization" || value != "Bearer "+token {
		t.Errorf("%s: %s", name, value)
	}
	if name, value := servers["open"].Credential(); name+value != "" {
		t.Errorf("%s: %s", name, value)
	}
	for name, change := range map[string]func(*ServerConfig){
		"http":     func(s *ServerConfig) { s.URL = "http://mcp.example.com/mcp" },
		"no_host":  func(s *ServerConfig) { s.URL = "https:///mcp" },
		"query":    func(s *ServerConfig) { s.URL += "?key=x" },
		"empty":    func(s *ServerConfig) { s.URL = "" },
		"user":     func(s *ServerConfig) { s.URL = "https://a:b@mcp.example.com/" },
		"no_tools": func(s *ServerConfig) { s.Tools = nil },
		"any_tool": func(s *ServerConfig) { s.Tools = []string{"*"} },
		"twice":    func(s *ServerConfig) { s.Tools = []string{"a", "a"} },
		"short":    func(s *ServerConfig) { s.Token = secret.New("short") },
		"line":     func(s *ServerConfig) { s.Token = secret.New(token + "\nX: 1") },
		"no_token": func(s *ServerConfig) {
			s.Token = secret.String{}
			s.Inject = secretpolicy.InjectConfig{Header: "x: {}"}
		},
		"protocol":  func(s *ServerConfig) { s.Inject.Header = "Mcp-Session-Id: {}" },
		"type":      func(s *ServerConfig) { s.Inject.Header = "content-type: {}" },
		"no_format": func(s *ServerConfig) { s.Inject.Header = "x-api-key" },
		"ca":        func(s *ServerConfig) { s.CA = "x" },
	} {
		bad := good
		change(&bad)
		if err := Validate(map[string]ServerConfig{"tracker": bad}); err == nil || strings.Contains(err.Error(), token) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"", "Tracker", "a/b", "a.b", "-a", strings.Repeat("a", 64)} {
		if err := Validate(map[string]ServerConfig{name: good}); err == nil {
			t.Errorf("accepted the name %q", name)
		}
	}
}

func TestParsePair(t *testing.T) {
	for target, want := range map[string]string{
		"mcp:list tracker":     "tracker",
		"mcp:call tracker/a.b": "tracker/a.b",
		"mcp:list tracker/a":   "",
		"mcp:list ":            "",
		"mcp:call tracker":     "",
		"mcp:call tracker/":    "",
		"mcp:call tracker/*":   "",
		"mcp:call tracker/a/b": "",
		"mcp:call Tracker/a":   "",
		"mcp:other tracker":    "",
	} {
		permission, name, _ := strings.Cut(target, " ")
		pair, err := ParsePair(permission, name)
		if pair.Target.String() != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q %v", target, pair.Target, err)
		}
	}
}
