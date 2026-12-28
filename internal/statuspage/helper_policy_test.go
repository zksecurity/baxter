package statuspage

import (
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
)

// The owner should see both the proposed helper and its expanded policy before approving.
func TestHelperPolicyReview(t *testing.T) {
	svc, _ := lifetimePages(t, config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))})
	req, err := submitReview(t.Context(), svc, newUIIdentity(t, svc), `gh_read_repo("acme/widgets").`, "")
	if err != nil {
		t.Fatal(err)
	}
	request := renderTestUI(t, svc, nil)
	page := request("GET", "/approve/"+req.RequestID, nil)
	expectPage(t, page, 200, []string{"Review", "acme/widgets", "gh_read_repo", "Approve", "Decline"}, []string{"gh_read_repo.dl"})
}
