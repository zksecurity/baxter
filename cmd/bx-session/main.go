//go:build linux

// Command bx-session lets Baxter's policy agent use what an operator types to a
// coding agent. It reads the terminal, records each message where the agent
// cannot write, and only then passes it on to the program in a sandbox.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zksecurity/baxter/internal/buildinfo"
	"github.com/zksecurity/baxter/internal/convscope/clichat"
)

const usage = `Usage:
  bx-session claude|codex [flags] [-- arguments for the program]
  bx-session acp [flags] -- PROGRAM [arguments...]
  bx-session resume [--data DIR] SESSION
  bx-session list [--data DIR]
  bx-session bridge [--data DIR] [--socket PATH]
  bx-session --version

Run "bx-session <mode> -h" for the flags. See docs/cli-sessions.md.
`

func main() {
	if len(os.Args) > 2 && os.Args[1] == "confine" {
		exit(confine(os.Args[2:]))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer stop()
	exit(run(ctx, os.Args[1:]))
}

func exit(err error) {
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bx-session: "+brief(clean(err.Error()), 2000))
		os.Exit(1)
	}
	os.Exit(0)
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet("bx-session "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultData(), "private directory of bx-session")
	switch args[0] {
	case "--help", "-h", "help":
		fmt.Print(usage)
		return nil
	case "--version":
		if len(args) != 1 {
			return errors.New("--version takes no arguments")
		}
		fmt.Println("bx-session", buildinfo.Version)
		return nil
	case clichat.Claude, clichat.Codex, clichat.ACP:
		o, err := startOptions(fs, args[0], args[1:])
		if err != nil {
			return err
		}
		return newSession(ctx, *data, args[0], o)
	case "resume":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("name one session, from bx-session list")
		}
		return resumeSession(ctx, *data, fs.Arg(0))
	case "list":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("list takes no positional arguments")
		}
		return listSessions(*data)
	case "bridge":
		socket := fs.String("socket", "", "Unix socket for Baxter (default $XDG_RUNTIME_DIR/bx-session/bridge.sock)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("use --socket to set the bridge socket path")
		}
		return serve(ctx, *data, *socket)
	}
	fmt.Fprint(os.Stderr, usage)
	return flag.ErrHelp
}

func defaultData() string {
	if dir := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "bx-session")
	}
	return filepath.Join(os.Getenv("HOME"), ".local/share/bx-session")
}

func startOptions(fs *flag.FlagSet, agent string, args []string) (options, error) {
	var o options
	fs.StringVar(&o.Workspace, "workspace", "", "directory the agent works in (default: the current one; required with --ssh and --container)")
	home := "DATA/home"
	if agent == clichat.ACP {
		home = "DATA/home-PROGRAM"
	}
	fs.StringVar(&o.Home, "home", "", "home directory of the agent in the sandbox (default "+home+")")
	fs.Var((*list)(&o.ReadOnly), "ro", "show a directory in the sandbox (repeatable)")
	fs.Var((*list)(&o.Writable), "rw", "let the agent change a directory (repeatable)")
	fs.Var((*list)(&o.Env), "env", "pass an environment variable by name (repeatable)")
	fs.StringVar(&o.SSH, "ssh", "", "run the agent in this SSH account instead of the sandbox")
	fs.StringVar(&o.Container, "container", "", "run the agent in this running container instead of the sandbox")
	fs.StringVar(&o.Engine, "engine", "podman", "container engine")
	if agent == clichat.Codex {
		fs.StringVar(&o.CodexSandbox, "codex-sandbox", "", "sandbox mode that Codex itself uses, such as danger-full-access")
	}
	if agent == clichat.ACP {
		fs.Usage = func() {
			fmt.Fprintln(fs.Output(), "Usage: bx-session acp [flags] -- PROGRAM [arguments...]")
			fmt.Fprintln(fs.Output(), "Run an ACP v1 agent over stdio, for example bx-session acp -- opencode acp")
			fs.PrintDefaults()
		}
	}
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	o.Args = fs.Args()
	far := o.SSH != "" || o.Container != ""
	if agent == clichat.ACP {
		if len(o.Args) == 0 {
			return o, errors.New("specify an ACP program, for example bx-session acp -- opencode acp")
		}
		o.Program, o.Args = o.Args[0], o.Args[1:]
		if err := validateProgram(o.Program); err != nil {
			return o, err
		}
		// Keep an explicit local path stable when resuming from another directory.
		if !far && strings.ContainsRune(o.Program, '/') {
			p, err := filepath.Abs(o.Program)
			if err != nil {
				return o, err
			}
			o.Program = p
		}
	}
	switch {
	case o.SSH != "" && o.Container != "":
		return o, errors.New("use one of --ssh and --container")
	case far && (len(o.ReadOnly) > 0 || len(o.Writable) > 0 || len(o.Env) > 0 || o.Home != ""):
		return o, errors.New("--ro, --rw, --env and --home are for the local sandbox")
	case far && !filepath.IsAbs(o.Workspace):
		return o, errors.New("--workspace must be an absolute path there")
	case far:
		return o, nil
	}
	var err error
	if o.Workspace, err = real(o.Workspace); err != nil {
		return o, err
	}
	for _, l := range [][]string{o.ReadOnly, o.Writable} {
		for i, p := range l {
			if l[i], err = real(p); err != nil {
				return o, err
			}
		}
	}
	return o, nil
}

// Remote launch uses env, which would interpret an option or an assignment
// in the program position before running the rest of the arguments.
func validateProgram(program string) error {
	if strings.TrimSpace(program) == "" || strings.HasPrefix(program, "-") || strings.ContainsAny(program, "=\x00\r\n") {
		return errors.New("specify an executable name or path for the ACP program")
	}
	return nil
}

// private makes a directory that only this user can enter.
func private(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
		return fmt.Errorf("%s must be a directory that only you can access", dir)
	}
	return nil
}

func newSession(ctx context.Context, data, agent string, o options) error {
	uuid := clichat.NewUUID()
	s := clichat.Session{ID: "cli-" + uuid, Agent: agent, StartedAt: time.Now().UTC()}
	sessions := filepath.Join(data, "sessions")
	for _, dir := range []string{data, sessions, filepath.Join(data, "identities"), filepath.Join(sessions, s.ID)} {
		if err := private(dir); err != nil {
			return err
		}
	}
	if o.SSH == "" && o.Container == "" {
		if o.Home == "" {
			name := "home"
			if agent == clichat.ACP {
				// Don't hand a new program Claude's, Codex's or another
				// program's saved logins. Use --home to select a profile.
				name += "-" + filepath.Base(o.Program)
			}
			o.Home = filepath.Join(data, name)
			if err := private(o.Home); err != nil {
				return err
			}
		}
		// Resume may run in a different directory. Store the same absolute
		// home as the one that was mounted for the original session.
		home, err := real(o.Home)
		if err != nil {
			return err
		}
		o.Home = home
	}
	var err error
	if s.Options, err = json.Marshal(o); err != nil {
		return err
	}
	if err := s.Save(filepath.Join(sessions, s.ID)); err != nil {
		return err
	}
	return converse(ctx, data, s, o)
}

func resumeSession(ctx context.Context, data, id string) error {
	for _, dir := range []string{data, filepath.Join(data, "sessions")} {
		if err := private(dir); err != nil {
			return err
		}
	}
	s, err := clichat.LoadSession(filepath.Join(data, "sessions"), id)
	if err != nil {
		return err
	}
	var o options
	if err := json.Unmarshal(s.Options, &o); err != nil {
		return err
	}
	if s.Agent == clichat.ACP {
		if err := validateProgram(o.Program); err != nil {
			return err
		}
		if s.Native == "" {
			return errors.New("the ACP agent never opened this session. Start a new session")
		}
	}
	return converse(ctx, data, s, o)
}

func listSessions(data string) error {
	entries, err := os.ReadDir(filepath.Join(data, "sessions"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		s, err := clichat.LoadSession(filepath.Join(data, "sessions"), e.Name())
		if err != nil {
			continue
		}
		var o options
		_ = json.Unmarshal(s.Options, &o)
		name := s.Agent
		if name == clichat.ACP {
			name += " " + filepath.Base(o.Program)
		}
		fmt.Printf("%s  %s  %-6s  %s\n", s.ID, s.StartedAt.Local().Format(time.DateTime), clean(name), clean(o.SSH+o.Container+" "+o.Workspace))
	}
	return nil
}

// Even a read-only mount allows connections to a Unix socket. Keep the
// bridge in a directory that newLocal always hides from the agent.
func bridgeSocket(data, socket string) (string, error) {
	root, err := real(data)
	if err != nil {
		return "", err
	}
	dir, name := filepath.Split(socket)
	parent, err := real(dir)
	if err != nil {
		return "", err
	}
	if name == "" || name == "." || name == ".." || (parent != root && !within(parent, "/run")) {
		return "", errors.New("put the bridge socket under /run or directly in the private data directory")
	}
	info, err := os.Stat(parent)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return "", errors.New("the bridge socket directory must not be writable by the group or others")
	}
	return filepath.Join(parent, name), nil
}

// serve answers Baxter. The socket is for the group too, so that Baxter can run as
// another user. The directory it is in decides who gets that far.
func serve(ctx context.Context, data, socket string) error {
	if socket == "" {
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if !filepath.IsAbs(dir) {
			return errors.New("set --socket")
		}
		dir = filepath.Join(dir, "bx-session")
		if err := private(dir); err != nil {
			return err
		}
		socket = filepath.Join(dir, "bridge.sock")
	}
	sessions := filepath.Join(data, "sessions")
	for _, dir := range []string{data, sessions} {
		if err := private(dir); err != nil {
			return err
		}
	}
	socket, err := bridgeSocket(data, socket)
	if err != nil {
		return err
	}
	if c, err := net.Dial("unix", socket); err == nil {
		c.Close()
		return errors.New("a bridge is already running")
	} else if errors.Is(err, syscall.ECONNREFUSED) {
		var st unix.Stat_t
		if err := unix.Lstat(socket, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Geteuid()) {
			return errors.New("refusing to replace anything other than your own stale bridge socket")
		}
		if err := os.Remove(socket); err != nil {
			return err
		}
	}
	old := unix.Umask(0o177)
	ln, err := net.Listen("unix", socket)
	unix.Umask(old)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(socket, 0o660); err != nil {
		return err
	}
	srv := &http.Server{Handler: clichat.Bridge(sessions), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute}
	context.AfterFunc(ctx, func() { srv.Close() })
	fmt.Println("bx-session: serving", socket)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
