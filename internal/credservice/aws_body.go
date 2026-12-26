package credservice

import (
	"time"

	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/membudget"
)

const (
	// A body is read before its permission is known, as it can name the action. While it is
	// parsed there are two copies.
	awsBodyCopies = 2
	// maxAWSBodyBytes limits what all agents together hold, and maxAgentAWSBodyBytes what one
	// does. It is enough for the largest request.
	maxAWSBodyBytes      = 512 << 20
	maxAgentAWSBodyBytes = 2 * awsBodyCopies * aws.MaxBody
	// unknownAWSBodyBytes is the limit for a body without a Content-Length. HTTP/3 does not need
	// one for a request without a body, and the SDKs give it for all others.
	unknownAWSBodyBytes = 1 << 20
	// awsBodyRate is the slowest upload of a body that Baxter reads, in bytes per second.
	awsBodyRate = 256 << 10
)

func newAWSBodies() *membudget.Budget {
	return &membudget.Budget{Total: maxAWSBodyBytes, PerAgent: maxAgentAWSBodyBytes}
}

// awsBodyTime is how long an agent may take to send a body of size bytes.
func awsBodyTime(size int64) time.Duration {
	return 30*time.Second + time.Duration(min(size, aws.MaxBody)/awsBodyRate)*time.Second
}
