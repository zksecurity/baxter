package gwclient

import (
	"os"
	"testing"

	"github.com/zksecurity/baxter/internal/testfixture/wsguard"
)

// TestMain fails the run when a test changed the gw state of whoever runs
// the tests (see wsguard).
func TestMain(m *testing.M) {
	os.Exit(wsguard.Run(m))
}
