//go:build live_decider

package credservice

// withLookup is op with what Baxter looks up in the API, see WithResource.
func withLookup(op toolOperation, name string) toolOperation {
	op.call.resource = name
	return op
}
