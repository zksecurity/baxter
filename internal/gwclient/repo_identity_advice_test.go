package gwclient

import (
	"net/http"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/errcode"
)

// A repository whose identity changed is fixed by releasing what binds it:
// a live grant with bx rm, the pending request with bx clear. gw names
// the one Baxter reported, never a grant that does not exist.
func TestRepositoryChangeAdvice(t *testing.T) {
	got := FormatClientError(&RemoteAPIError{Status: http.StatusConflict, Code: errcode.RepositoryIdentityChanged})
	if !strings.Contains(got, "Verify the repository with the owner") {
		t.Errorf("identity change: %q", got)
	}
}
