package credservice

import (
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/aws"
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

// awsBodies counts the memory of request bodies, for each agent and in total.
type awsBodies struct {
	mu     sync.Mutex
	total  int64
	agents map[string]int64
}

// reserve counts a body of size bytes. The caller has to call release when it is done with the
// request. Without room it returns false.
func (b *awsBodies) reserve(agent string, size int64) (release func(), ok bool) {
	size = min(size, aws.MaxBody) * awsBodyCopies // it is refused beyond that
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total+size > maxAWSBodyBytes || b.agents[agent]+size > maxAgentAWSBodyBytes {
		return nil, false
	}
	if b.agents == nil {
		b.agents = map[string]int64{}
	}
	b.total += size
	b.agents[agent] += size
	return sync.OnceFunc(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.total -= size
		if b.agents[agent] -= size; b.agents[agent] == 0 {
			delete(b.agents, agent)
		}
	}), true
}

// awsBodyTime is how long an agent may take to send a body of size bytes.
func awsBodyTime(size int64) time.Duration {
	return 30*time.Second + time.Duration(min(size, aws.MaxBody)/awsBodyRate)*time.Second
}
