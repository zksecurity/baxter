package convscope

import "github.com/zksecurity/baxter/internal/decider/requestinfo"

// For permissions_test.go, which needs a package that uses this one.

var ErrOneThing = errOneThing

var OperationNames = func() (names []string) {
	for _, op := range operations {
		names = append(names, op.Op)
	}
	return names
}()

func OperationOf(req requestinfo.RequestInfo) (string, error) {
	c, err := callOf(req)
	return c.op, err
}
