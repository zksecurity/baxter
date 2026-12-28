package gitgw

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/testfixture/policytest"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

func TestRefusedPushNamesPolicyReviewOnlyWhenAllowed(t *testing.T) {
	cfg := &config.Config{
		Instance:  "git-refused-alternative-test",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		Owner:     "approver", Clients: map[string]config.ClientConfig{enrolled.Client: {Policy: `deny() :- request("git.push",_, "main").
approval() :- request(_).`}},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	repo := concOwner + "/" + concRepo
	e := newConcEnvWithAuthorizer(t, mgr)

	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	req := policytest.Approve(t, mgr, identity, fetchPolicy+"\n"+pushPolicy("own"))
	next := e.commit(e.mainOID, "change")
	out, err := e.push(req.SessionID, next, "refs/heads/main")
	want := "Baxter policy denies this request"
	if err == nil || !strings.Contains(out, want) {
		t.Fatalf("refused push to main: %v\n%s\nwant %q", err, out, want)
	}
	out, err = e.push(req.SessionID, next, "refs/heads/release")
	if err == nil || !strings.Contains(out, "bx request --policy") || !strings.Contains(out, repo+"@release") {
		t.Fatalf("requestable push to release: %v\n%s", err, out)
	}
}
