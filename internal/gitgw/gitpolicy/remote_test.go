package gitpolicy_test

import (
	"github.com/zksecurity/baxter/internal/gitgw/gitpolicy"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/sshtest"
	"testing"
)

func TestRemoteTrust(t *testing.T) {
	const host = "git.example.test"
	key, pin := sshtest.GenerateEd25519KeyPair(t)
	valid := gitpolicy.Remote{SSHKey: secret.New(key), HostKeys: []string{pin}}
	lab := valid
	lab.GitLabAPIURL = "https://git.example.test"
	if err := lab.Validate(host); err != nil || lab.Equal(valid) {
		t.Fatalf("GitLab remote: %v", err)
	}
	lab.SSHKey = secret.String{}
	if lab.Validate(host) == nil {
		t.Fatal("GitLab visibility cannot substitute for an SSH key")
	}
	if err := valid.Validate(host); err != nil || valid.User() != "git" || valid.Address(host) != host+":22" {
		t.Fatalf("remote defaults: %v", err)
	}
	for _, bad := range []string{"github.com", "ssh.github.com", "bx.invalid", "git@host", "host/path", "host:22", "GIT.EXAMPLE.TEST"} {
		if valid.Validate(bad) == nil {
			t.Errorf("accepted host %q", bad)
		}
	}
	for name, change := range map[string]func(*gitpolicy.Remote){
		"pin missing":     func(r *gitpolicy.Remote) { r.HostKeys = nil },
		"pin malformed":   func(r *gitpolicy.Remote) { r.HostKeys = []string{"invalid"} },
		"key":             func(r *gitpolicy.Remote) { r.SSHKey = secret.New("invalid") },
		"user":            func(r *gitpolicy.Remote) { r.SSHUser = "git@host" },
		"address":         func(r *gitpolicy.Remote) { r.SSHUpstreamAddr = "ssh://host:port" },
		"insecure GitLab": func(r *gitpolicy.Remote) { r.GitLabAPIURL = "http://git.example.test" },
		"GitLab path":     func(r *gitpolicy.Remote) { r.GitLabAPIURL = "https://git.example.test/api" },
		"GitLab user":     func(r *gitpolicy.Remote) { r.GitLabAPIURL = "https://user@git.example.test" },
	} {
		bad := valid
		change(&bad)
		if bad.Validate(host) == nil || valid.Equal(bad) {
			t.Errorf("accepted %s", name)
		}
	}
}
