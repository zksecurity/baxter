package gitpolicy

import (
	"errors"
	"net"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/secret"
)

// Remote connects one public Git host name to an operator-controlled SSH
// destination. Only the name is advertised to clients.
type Remote struct {
	GitLabAPIURL    string        `yaml:"gitlab-api-url,omitempty"`
	SSHKey          secret.String `yaml:"ssh-key"`
	SSHUpstreamAddr string        `yaml:"ssh-upstream-addr,omitempty"`
	SSHUser         string        `yaml:"ssh-user,omitempty"`
	HostKeys        []string      `yaml:"host-keys"`
}

func (r Remote) Address(host string) string {
	if r.SSHUpstreamAddr != "" {
		return r.SSHUpstreamAddr
	}
	return net.JoinHostPort(host, "22")
}

func (r Remote) User() string {
	if r.SSHUser != "" {
		return r.SSHUser
	}
	return "git"
}

func (r Remote) Equal(other Remote) bool {
	return r.GitLabAPIURL == other.GitLabAPIURL &&
		r.SSHUpstreamAddr == other.SSHUpstreamAddr && r.User() == other.User() &&
		r.SSHKey.Equal(other.SSHKey) && slices.Equal(r.HostKeys, other.HostKeys)
}

func RemoteHost(host string) bool {
	return ValidHost(host) && host != GitHub && host != "ssh.github.com"
}

var username = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$`)

func (r Remote) Validate(host string) error {
	if !RemoteHost(host) {
		return errors.New("git: invalid or reserved host name")
	}
	if !username.MatchString(r.User()) {
		return errors.New("git: invalid ssh-user")
	}
	if err := cfgval.ValidateHostPort("git.ssh-upstream-addr", r.Address(host)); err != nil {
		return err
	}
	if r.GitLabAPIURL != "" {
		if strings.ContainsAny(r.GitLabAPIURL, "?#") {
			return errors.New("git: gitlab-api-url requires an HTTPS origin")
		}
		if err := cfgval.ValidateHTTPSOrigin("git.gitlab-api-url", r.GitLabAPIURL); err != nil {
			return err
		}
	}
	if _, err := ssh.ParsePrivateKey([]byte(r.SSHKey.Reveal())); err != nil {
		return errors.New("git: invalid SSH private key")
	}
	if len(r.HostKeys) == 0 {
		return errors.New("git: pinned host-keys are required")
	}
	for _, key := range r.HostKeys {
		if _, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(key)); err != nil || len(rest) != 0 || len(opts) != 0 {
			return errors.New("git: invalid pinned host key")
		}
	}
	return nil
}

func IsPermission(perm string) bool { return perm == PermFetch || perm == PermPush }
