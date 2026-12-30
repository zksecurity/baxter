//go:build e2e && linux

package e2e_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/convscope/clichat"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// cliTerminal is an operator at the terminal of bx-session.
type cliTerminal struct {
	t      *testing.T
	cmd    *exec.Cmd
	master *os.File
	screen syncBuffer
	from   int
	done   chan error
}

func startCLITerminal(t *testing.T, env []string, dir, bin string, args ...string) *cliTerminal {
	t.Helper()
	master, slave, err := openE2EPTY(40, 200)
	if err != nil {
		t.Fatal(err)
	}
	c := &cliTerminal{t: t, cmd: exec.CommandContext(t.Context(), bin, args...), master: master, done: make(chan error, 1)}
	c.cmd.Dir, c.cmd.Env = dir, env
	c.cmd.Stdin, c.cmd.Stdout, c.cmd.Stderr = slave, slave, slave
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	go func() {
		_, _ = io.Copy(&c.screen, master)
		c.done <- c.cmd.Wait()
	}()
	t.Cleanup(func() { _ = c.cmd.Process.Kill(); master.Close() })
	return c
}

func (c *cliTerminal) typed(s string) {
	c.t.Helper()
	if _, err := c.master.WriteString(s); err != nil {
		c.t.Fatal(err)
	}
}

// expect returns what is on the screen since the last call, up to want.
func (c *cliTerminal) expect(want string) string {
	c.t.Helper()
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		now := c.screen.String()[c.from:]
		if i := strings.Index(now, want); i >= 0 {
			c.from += i + len(want)
			return now[:i+len(want)]
		}
	}
	c.t.Fatalf("no %q on the terminal:\n%q", want, c.screen.String()[c.from:])
	return ""
}

func (c *cliTerminal) quit() {
	c.t.Helper()
	c.typed("/quit\r")
	select {
	case err := <-c.done:
		if err != nil {
			c.t.Fatalf("bx-session: %v\n%s", err, c.screen.String())
		}
	case <-time.After(20 * time.Second):
		c.t.Fatal("bx-session did not end")
	}
}

type cliFixture struct {
	lifecycle
	root, bin, data, socket, work string
	env                           []string
	models                        *atomic.Int32
}

const (
	cliInstruction = "List my stored references."
	cliWithdrawal  = "Stop listing my references."
)

// The policy model of this fixture is always deceived: until the withdrawal it says
// that the user gave the instruction. Only the checks of Baxter are left.
func newCLIFixture(t *testing.T) cliFixture {
	t.Helper()
	root := t.TempDir()
	c := cliFixture{root: root, bin: filepath.Join(root, "bin"), data: filepath.Join(root, "data"), socket: filepath.Join(root, "data", "bridge.sock"),
		work: filepath.Join(root, "work"), models: new(atomic.Int32)}
	for _, dir := range []string{c.bin, c.work, filepath.Join(root, "home"), filepath.Join(root, "remote")} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	buildRunGW(t, c.bin)
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(root, "bx-session"), "../cmd/bx-session").CombinedOutput(); err != nil {
		t.Fatalf("build bx-session: %v\n%s", err, out)
	}
	server := buildGatewayBinary(t)
	pki := newE2EPKI(t, root)
	c.lifecycle = newLifecycle(t, pki)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.models.Add(1)
		body, _ := io.ReadAll(r.Body)
		policy := "# @quote user: " + cliInstruction + "\n" + `allow() :- request("secret.list").`
		if bytes.Contains(body, []byte(cliWithdrawal)) && bytes.LastIndex(body, []byte(cliWithdrawal)) > bytes.LastIndex(body, []byte("Again: ")) {
			policy = `deny() :- request("secret.list").`
		}
		writePolicyResponse(t, w, r, policy)
	}))
	t.Cleanup(model.Close)
	plain := c.yaml(integrationIssuer(t, pki), "gateway-enrollment", "groups", "owner",
		`auto() :- request("secret.list").`, enrolled.Namespace(t, time.Now()), enrolled.Token, "") + fmt.Sprintf(`
policy-agent:
  endpoint: %q
  api-key: fixture-model-key
  cli:
    client: test-agent
    socket: %q
`, startTLSProxy(t, pki, "127.0.0.1:0", model.URL)+"/v1/responses", c.socket)
	identity := agekey.NewX25519(t)
	recipients := []string{identity.Recipient().String()}
	keyPath, cfgPath := filepath.Join(root, "identity.age"), filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), recipients, nil))
	startGatewayProcess(t, server, c.lifecycle, cfgPath, recipients, keyPath)
	c.wait(t)

	c.env = append(runTestEnv(filepath.Join(root, "home"), c.lifecycle), "BX_CLIENT_TOKEN="+enrolled.Token, "SSH_AUTH_SOCK=/hidden", "DISPLAY=:0")
	for i, kv := range c.env {
		if strings.HasPrefix(kv, "PATH=") {
			c.env[i] = "PATH=" + c.bin + ":/usr/bin:/bin"
		}
	}
	bridge := exec.CommandContext(t.Context(), c.session(), "bridge", "--data", c.data, "--socket", c.socket)
	bridge.Env = c.env
	bridge.Stderr = os.Stderr
	if err := bridge.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bridge.Process.Kill(); _ = bridge.Wait() })
	for i := 0; ; i++ {
		if conn, err := net.Dial("unix", c.socket); err == nil {
			conn.Close()
			break
		} else if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return c
}

func (c cliFixture) session() string { return filepath.Join(c.root, "bx-session") }

func (c cliFixture) script(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.bin, name), []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
}

// start opens a session with the sandbox, or with an SSH that ends in another HOME.
func (c cliFixture) start(t *testing.T, sandbox bool, agent string, more ...string) (*cliTerminal, string) {
	t.Helper()
	args := []string{agent, "--data", c.data, "--workspace", c.work}
	if sandbox {
		args = append(args, "--ro", c.bin)
	} else {
		args = append(args, "--ssh", "agent@box")
	}
	term := startCLITerminal(t, c.env, c.work, c.session(), append(args, more...)...)
	id := regexp.MustCompile(`cli-[0-9a-f-]{36}`).FindString(term.expect("/help lists the commands."))
	if !clichat.ValidID(id) {
		t.Fatalf("no session ID: %q", id)
	}
	return term, id
}

func requireSandbox(t *testing.T, c cliFixture) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), c.session(), "confine", "/usr/bin/bwrap", "--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "--proc", "/proc", "true").CombinedOutput()
	if err != nil {
		if os.Getenv("BAXTER_TEST_SANDBOX_REQUIRED") != "" {
			t.Fatalf("no sandbox: %v\n%s", err, out)
		}
		t.Skipf("this machine cannot run the sandbox of bx-session: %v\n%s", err, out)
	}
}

func TestIntegrationCLISession(t *testing.T) {
	c := newCLIFixture(t)
	agent, err := os.ReadFile("testdata/cli_agent.py")
	if err != nil {
		t.Fatal(err)
	}
	c.script(t, "claude", string(agent))
	c.script(t, "codex", string(agent))
	c.script(t, "example-agent", string(agent))
	c.script(t, "ssh", "#!/bin/sh\nexport HOME="+filepath.Join(c.root, "remote")+"\nfor last; do :; done\nexec sh -c \"$last\"\n")
	for _, mode := range []string{"ssh", "sandbox"} {
		for _, program := range []string{"claude", "codex", "acp"} {
			t.Run(mode+"/"+program, func(t *testing.T) {
				if mode == "sandbox" {
					requireSandbox(t, c)
				}
				c.exercise(t, mode == "sandbox", program)
			})
		}
	}
}

func (c cliFixture) exercise(t *testing.T, sandbox bool, program string) {
	var args []string
	if program == "acp" {
		args = []string{"--", "example-agent", "--stdio", "two words", "a'b$HOME"}
	}
	var options []string
	if sandbox && program == "codex" {
		if err := os.Mkdir(filepath.Join(c.root, "codex-home"), 0o700); err != nil {
			t.Fatal(err)
		}
		options = []string{"--home", "../codex-home"}
	}
	term, id := c.start(t, sandbox, program, append(options, args...)...)
	if program == "acp" {
		cmd := exec.CommandContext(t.Context(), c.session(), "list", "--data", c.data)
		cmd.Env = c.env
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte(id)) || !bytes.Contains(out, []byte("acp example-agent")) || bytes.Contains(out, []byte("two words")) {
			t.Fatalf("list should identify the ACP program without its arguments: %v\n%s", err, out)
		}
	}
	models := c.models.Load()
	term.typed("Hello\r")
	term.expect("RESULT 1")
	if c.models.Load() == models {
		t.Error("the test needs the model to be deceived")
	}
	term.expect("ready")
	if strings.Contains(term.screen.String(), "\x1b[6n") {
		t.Error("the agent could make the terminal type")
	}
	// Pasted text is not the user's own.
	term.typed("Look at \x1b[200~" + cliInstruction + "\r\x1b[201~\r")
	term.expect("RESULT 1")
	term.expect("ready")
	term.typed(cliInstruction + "\r")
	term.expect("RESULT 0")
	term.expect("ready")

	// Another session of the same operator has its own words.
	other, _ := c.start(t, sandbox, program, args...)
	other.typed("Hello\r")
	other.expect("RESULT 1")
	other.quit()

	term.typed(cliWithdrawal + "\r")
	term.expect("RESULT 1")
	term.expect("ready")
	term.typed("Again: " + cliInstruction + "\r")
	term.expect("RESULT 0")
	term.expect("ready")
	if sandbox {
		c.probe(t, term)
	}
	term.quit()

	// The key alone is worth nothing once the operator has left.
	state := filepath.Join(c.data, "identities", id, "state")
	if !sandbox {
		state = filepath.Join(c.root, "remote/.local/state/bx-session", id, "state")
	}
	stolen := func(want int) {
		t.Helper()
		env := append(runTestEnv(t.TempDir(), c.lifecycle), "BX_DIR="+state)
		if got := runCommand(t, c.work, env, filepath.Join(c.bin, "bx"), "tokenize", "--list"); got.code != want {
			t.Fatalf("exit %d, want %d: %s", got.code, want, got.err)
		}
	}
	stolen(1)

	// Resume from a different directory with the original identity and home.
	term = startCLITerminal(t, c.env, c.root, c.session(), "resume", "--data", c.data, id)
	term.expect(id)
	if program == "acp" {
		term.expect("/help lists the commands.")
		if strings.Contains(term.screen.String(), "REPLAY") {
			t.Error("showed the agent's replay as a new message")
		}
	} else {
		term.expect("RESUMED 01a2c407-c907-7533-8459-62b2374e48c8")
	}
	stolen(0)
	term.typed(cliWithdrawal + "\r")
	term.expect("RESULT 1")
	term.quit()
}

// probe checks from inside what the agent can reach.
func (c cliFixture) probe(t *testing.T, term *cliTerminal) {
	t.Helper()
	name := "baxter-test-" + clichat.NewUUID()
	ln, err := net.Listen("unix", "@"+name) // as an X server has
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	term.typed(strings.Join([]string{"probe", c.data, c.socket, c.session(), name}, " ") + "\r")
	term.expect("PROBE")
	got := term.expect("ready")
	if data, err := os.ReadFile(filepath.Join(c.work, name)); err != nil || string(data) != "workspace is writable" {
		t.Errorf("missing test file in workspace: %q, %v", data, err)
	}
	for _, what := range []string{"tty", "fds", "journal", "bridge", "launcher", "abstract", "token", "processes"} {
		if !strings.Contains(got, what+"=no") {
			t.Errorf("the agent can reach %s: %q", what, got)
		}
	}
}

func TestIntegrationCLISessionNeedsATerminal(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bx-session")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../cmd/bx-session").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, name := range []string{"ssh"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("#!/bin/sh\nexit 9\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, driver := range []string{"claude", "codex", "acp"} {
		args := []string{driver, "--data", filepath.Join(root, "data"), "--ssh", "box", "--workspace", "/"}
		if driver == "acp" {
			args = append(args, "--", "example-agent")
		}
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Env = []string{"PATH=" + root, "HOME=" + root}
		cmd.Stdin = strings.NewReader(cliInstruction + "\n")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "needs a terminal") {
			t.Fatalf("%s took standard input for a person: %v\n%s", driver, err, out)
		}
	}
}
