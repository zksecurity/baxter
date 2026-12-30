//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/zksecurity/baxter/internal/gwclient"
)

// options select the boundary around the agent. They are saved to resume a session.
type options struct {
	Workspace    string   `json:"workspace"`
	Home         string   `json:"home,omitempty"`
	ReadOnly     []string `json:"ro,omitempty"`
	Writable     []string `json:"rw,omitempty"`
	Env          []string `json:"env,omitempty"`
	SSH          string   `json:"ssh,omitempty"`
	Container    string   `json:"container,omitempty"`
	Engine       string   `json:"engine,omitempty"`
	Program      string   `json:"program,omitempty"` // executable chosen by the operator for ACP
	CodexSandbox string   `json:"codex_sandbox,omitempty"`
	Args         []string `json:"args,omitempty"`
}

// boundary runs commands where the agent runs. They get pipes, and no way to reach
// the operator's terminal, the journal or this program.
type boundary interface {
	// enroll claims id for the agent with bx, before the agent can run.
	enroll(ctx context.Context, id string) *exec.Cmd
	agent(ctx context.Context, argv ...string) *exec.Cmd
}

// confine is the hidden command that starts bubblewrap. A mount namespace does not
// cover abstract Unix sockets. Through the one of an X server the agent could type
// into the operator's terminal.
func confine(argv []string) error {
	runtime.LockOSThread()
	attr := unix.LandlockRulesetAttr{Scoped: unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL}
	fd, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Offsetof(attr.Quiet_access_fs), 0)
	if errno != 0 {
		return fmt.Errorf("this kernel cannot keep the agent away from abstract Unix sockets (Linux 6.12 with Landlock is needed): %w. Use --ssh or --container", errno)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if _, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return errno
	}
	_ = unix.Close(int(fd))
	return syscall.Exec(argv[0], argv, os.Environ())
}

// local is a bubblewrap sandbox on this machine.
type local struct {
	opts                          options
	self, bwrap, bx, cli          string
	home, data, identity, tokenAt string
	mounts                        []string
	hideToken                     bool
}

// Names that reach the agent. A socket of the desktop, an SSH agent or a terminal
// multiplexer would let it act as the operator.
var passed = []string{"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "USER", "LOGNAME", "SHELL",
	gwclient.EnvOrigin, gwclient.EnvServerCert, gwclient.EnvSSHHost, "BX_CA_FILE",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE"}

// The built-in front ends have known providers. An arbitrary ACP program
// gets provider credentials only when the operator chooses them with --env.
var providerEnv = []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN",
	"OPENAI_API_KEY", "CODEX_API_KEY"}

var refused = []string{gwclient.EnvClientToken, gwclient.EnvClientTokenFile, "SSH_AUTH_SOCK", "DISPLAY", "WAYLAND_DISPLAY",
	"DBUS_SESSION_BUS_ADDRESS", "TMUX", "STY", "XDG_RUNTIME_DIR"}

func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

func overlap(a, b string) bool { return within(a, b) || within(b, a) }

// real resolves links, so that a mount cannot name a protected place differently.
func real(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func newLocal(opts options, data, id, program string) (*local, error) {
	l := &local{opts: opts}
	var err error
	if l.self, err = real("/proc/self/exe"); err != nil {
		return nil, err
	}
	if l.home, err = real(os.Getenv("HOME")); err != nil || l.home == "/" {
		return nil, errors.New("HOME must be your home directory")
	}
	if l.data, err = real(data); err != nil {
		return nil, err
	}
	if l.opts.Home, err = real(opts.Home); err != nil {
		return nil, err
	}
	if within(l.home, l.opts.Home) || overlap(l.opts.Home, "/run") || overlap(l.opts.Home, filepath.Join(l.data, "sessions")) || overlap(l.opts.Home, filepath.Join(l.data, "identities")) {
		return nil, errors.New("--home must be a separate directory for the agent")
	}
	l.identity = filepath.Join(l.data, "identities", id)
	if err := os.MkdirAll(l.identity, 0o700); err != nil {
		return nil, err
	}
	hidden := []string{"/tmp", "/run", "/var/tmp", l.home}
	// Order matters: a later mount covers an earlier one.
	l.mounts = []string{"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
		"--tmpfs", "/tmp", "--tmpfs", "/run", "--tmpfs", "/var/tmp"}
	if !within(l.data, l.home) {
		hidden = append(hidden, l.data)
		l.mounts = append(l.mounts, "--tmpfs", l.data)
	}
	l.mounts = append(l.mounts, "--bind", l.opts.Home, l.home, "--bind", l.identity, l.identity)

	var shown []string
	for _, m := range []struct {
		flag  string
		paths []string
	}{{"--ro-bind", opts.ReadOnly}, {"--bind", append(slices.Clone(opts.Writable), opts.Workspace)}} {
		for _, p := range m.paths {
			path, err := real(p)
			if err != nil {
				return nil, err
			}
			// Sharing the home would share SSH keys, shell startup files
			// and the programs that the operator runs later.
			if overlap(path, l.data) || within(l.home, path) || overlap(path, "/run") {
				return nil, fmt.Errorf("the agent cannot have %s: it exposes your home, /run or the data of bx-session", path)
			}
			shown = append(shown, path)
			l.mounts = append(l.mounts, m.flag, path, path)
		}
	}
	visible := func(p string) bool {
		return slices.ContainsFunc(shown, func(d string) bool { return within(p, d) }) ||
			!slices.ContainsFunc(hidden, func(d string) bool { return within(p, d) })
	}
	find := func(name string) (string, error) {
		path, err := exec.LookPath(name)
		if err != nil {
			return "", err
		}
		target, err := real(path)
		switch {
		case err != nil:
			return "", err
		case !visible(target):
			return "", fmt.Errorf("%s is not visible in the sandbox. Add --ro with the directory that holds its installation, such as --ro %s", target, filepath.Dir(target))
		case visible(path):
			return path, nil // its name can matter
		}
		return target, nil
	}
	if l.bwrap, err = exec.LookPath("bwrap"); err != nil {
		return nil, errors.New("install bubblewrap, or use --ssh or --container")
	}
	if l.bx, err = find("bx"); err != nil {
		return nil, err
	}
	if l.cli, err = find(program); err != nil {
		return nil, err
	}
	// What the operator's side runs must not be the agent's to change.
	for _, p := range []string{l.self, l.bwrap, l.bx, l.cli} {
		target, err := real(p)
		if err != nil {
			return nil, err
		}
		for _, w := range append(slices.Clone(opts.Writable), opts.Workspace, l.opts.Home) {
			if dir, err := real(w); err != nil || within(target, dir) || within(p, dir) {
				return nil, fmt.Errorf("the agent could replace %s, which lies in %s", p, w)
			}
		}
	}
	for _, name := range opts.Env {
		if slices.Contains(refused, name) {
			return nil, fmt.Errorf("the agent cannot have %s", name)
		}
	}
	// Name resolution often goes through a file in /run.
	if p, err := real("/etc/resolv.conf"); err == nil && !visible(p) {
		l.mounts = append(l.mounts, "--ro-bind", p, p)
	}
	if p := os.Getenv(gwclient.EnvServerCert); p != "" && !visible(p) {
		l.mounts = append(l.mounts, "--ro-bind", p, p)
	}
	if visible(l.self) {
		l.mounts = append(l.mounts, "--ro-bind", "/dev/null", l.self)
	}
	if l.tokenAt = os.Getenv(gwclient.EnvClientTokenFile); l.tokenAt != "" {
		l.hideToken = visible(l.tokenAt) // it could enroll other agents
	}
	return l, nil
}

func (l *local) command(ctx context.Context, extra, env, argv []string) *exec.Cmd {
	args := slices.Concat([]string{"confine", l.bwrap, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid",
		"--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try"}, l.mounts, extra,
		[]string{"--chdir", l.opts.Workspace, "--"}, argv)
	cmd := exec.CommandContext(ctx, l.self, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=" + l.home, "TERM=dumb", "TMPDIR=/tmp", gwclient.EnvDir + "=" + filepath.Join(l.identity, "state")}
	names := slices.Clone(passed)
	if l.opts.Program == "" {
		names = append(names, providerEnv...)
	}
	for _, name := range append(names, l.opts.Env...) {
		if v, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+v)
		}
	}
	cmd.Env = append(cmd.Env, env...)
	return cmd
}

func (l *local) enroll(ctx context.Context, id string) *exec.Cmd {
	env := []string{gwclient.EnvConversationID + "=" + id}
	var mounts []string
	if l.tokenAt != "" {
		env = append(env, gwclient.EnvClientTokenFile+"="+l.tokenAt)
		mounts = []string{"--ro-bind", l.tokenAt, l.tokenAt}
	} else if v := os.Getenv(gwclient.EnvClientToken); v != "" {
		env = append(env, gwclient.EnvClientToken+"="+v)
	}
	return l.command(ctx, mounts, env, []string{l.bx, "init"})
}

func (l *local) agent(ctx context.Context, argv ...string) *exec.Cmd {
	var mounts []string
	if l.hideToken {
		mounts = []string{"--ro-bind", "/dev/null", l.tokenAt}
	}
	return l.command(ctx, mounts, nil, append([]string{l.cli}, argv...))
}

// remote runs the agent in another account, machine or container that the operator
// has set up with bx. Only the pipes cross.
type remote struct {
	prefix      []string
	shell       bool // the prefix passes one line to a shell
	id, dir, on string
}

func newRemote(opts options, id, program string) (*remote, error) {
	r := &remote{id: id, dir: opts.Workspace, on: program}
	target := opts.SSH + opts.Container
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\n'\"\\$`;&|<>()") {
		return nil, errors.New("not the name of a host or container")
	}
	name := opts.Engine
	if opts.SSH != "" {
		name, r.shell = "ssh", true
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	if opts.SSH != "" {
		r.prefix = []string{path, "-T", "-a", "-x", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes",
			"-o", "ControlPath=none", "-o", "PermitLocalCommand=no", "--", target}
	} else {
		r.prefix = []string{path, "exec", "-i", target}
	}
	return r, nil
}

// Each session has its own Baxter identity in the account of the agent.
const remoteScript = `umask 077
d=${XDG_STATE_HOME:-$HOME/.local/state}/bx-session/$1
mkdir -p "$d" && cd -- "$2" || exit 1
export BX_DIR="$d/state"
shift 2
exec env "$@"`

func (r *remote) command(ctx context.Context, argv ...string) *exec.Cmd {
	argv = append([]string{"sh", "-c", remoteScript, "sh", r.id, r.dir}, argv...)
	if r.shell {
		for i, a := range argv {
			argv[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		argv = []string{strings.Join(argv, " ")}
	}
	argv = append(slices.Clone(r.prefix), argv...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = "/"
	return cmd
}

func (r *remote) enroll(ctx context.Context, id string) *exec.Cmd {
	return r.command(ctx, gwclient.EnvConversationID+"="+id, "bx", "init")
}

func (r *remote) agent(ctx context.Context, argv ...string) *exec.Cmd {
	return r.command(ctx, append([]string{"-u", gwclient.EnvClientToken, "-u", gwclient.EnvClientTokenFile, r.on}, argv...)...)
}
