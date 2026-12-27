package convscope

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// Only a request for a command has what is said about commands.
func TestCommandNote(t *testing.T) {
	for req, want := range map[*requestinfo.RequestInfo]string{
		{Permission: "cloudflare:dns", Target: "acme.dev", Method: "GET", Path: "/client/v4/zones"}: apiNote,
		{Permission: "ssh:staging:deploy:exec", Target: "staging", Command: "uptime"}:               commandNote,
		{Permission: "ssh:staging:deploy:exec", Target: "staging"}:                                  commandNote,
		{Permission: "ssh:staging:deploy:sftp", Target: "staging"}:                                  wholeNote,
		{Permission: "hcloud:write", Target: "prod"}:                                                wholeNote,
	} {
		p, err := Explorer{Whole: true}.Prompt("", "", *req)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(p.Shared, want) || strings.Contains(p.Shared, commandNote) != (want == commandNote) ||
			strings.Contains(p.Shared, apiNote) != (want == apiNote) {
			t.Errorf("%s has the wrong note", req.Permission)
		}
	}
}
