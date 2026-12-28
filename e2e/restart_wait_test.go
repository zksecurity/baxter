//go:build e2e

package e2e_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// Pending requests live in Baxter's memory, so a restart loses them.
// bx wait says so, and says to run bx request again, whether Baxter
// restarted while bx wait was waiting or before it ran.
func TestIntegrationWaitAcrossGatewayRestart(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()
	plain := f.yaml(issuer, "gateway-enrollment", "groups", "owner", "", ca, enrolled.Token, "")
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	start := func() *gatewayProc {
		p := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
		f.wait(t)
		return p
	}
	proc := start()

	env := runTestEnv(root, f)
	runGW := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
	}
	initResult := runGW([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init")
	if initResult.code != 0 || initResult.err != "" {
		t.Fatalf("bx init: %+v", initResult)
	}
	agent := extractCLIField(t, initResult.out, "name: ")
	request := func() {
		t.Helper()
		if got := runGW(nil, "request", "--policy", policyPath(t, reviewPolicy)); got.code != 10 || got.err != "" {
			t.Fatalf("bx request: %+v", got)
		}
	}

	// Baxter restarts while bx wait waits.
	request()
	var stdout, stderr bytes.Buffer
	wait := exec.CommandContext(t.Context(), gwBin, "wait")
	wait.Dir, wait.Env, wait.Stdout, wait.Stderr = work, env, &stdout, &stderr
	if err := wait.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = wait.Wait()
		close(done)
	}()
	// bx wait lists requests before starting the long poll. The listing
	// is logged on completion, while the poll is only logged when it ends.
	listed := func() bool {
		for line := range strings.SplitSeq(proc.logs.String(), "\n") {
			var event struct {
				Msg, Method, Route string
				AgentID            string `json:"agent_id"`
				Status             int
			}
			if json.Unmarshal([]byte(line), &event) == nil && event.Msg == "agent_control" &&
				event.Method == http.MethodGet && event.Route == "/gw/v1/requests" &&
				event.AgentID == agent && event.Status == http.StatusOK {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(10 * time.Second)
	for !listed() {
		if time.Now().After(deadline) {
			t.Fatal("bx wait did not list its requests within 10s")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	proc.stop()
	proc = start()
	defer proc.stop()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		_ = wait.Process.Kill()
		<-done
		t.Fatal("bx wait still running a minute after Baxter restarted")
	}
	const lost = "pending reviews do not survive a Baxter restart"
	if code := wait.ProcessState.ExitCode(); code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), lost) {
		t.Fatalf("bx wait across a restart: exit %d, stdout %q, stderr %q; want exit 1 and %q", code, stdout.String(), stderr.String(), lost)
	}

	// Baxter restarted before bx wait ran.
	request()
	proc.stop()
	start()
	const none = "bx wait: no pending review. Use bx status to see recent requests.\n"
	if got := runGW(nil, "wait"); got.code != 1 || got.out != "" || got.err != none {
		t.Fatalf("bx wait after a restart: %+v, want exit 1 and %q", got, none)
	}
}
