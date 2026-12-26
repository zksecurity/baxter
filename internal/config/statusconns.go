package config

import (
	"errors"
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/zksecurity/baxter/internal/config/cfgval"
)

const (
	// MaxStatusPageConnections limits all connections to the owner UI.
	MaxStatusPageConnections = 128
	// DefaultStatusPageConnectionsPerAddress leaves half for others and is
	// enough for a reverse proxy, where all connections share one address.
	DefaultStatusPageConnectionsPerAddress = 64
)

// ErrBootstrapConnectionsEncrypted reports a SOPS-encrypted
// status-page.max-connections-per-address, which locked startup must read.
var ErrBootstrapConnectionsEncrypted = errors.New("bootstrap yaml: status-page.max-connections-per-address must be unencrypted")

func validateConnectionsPerAddress(n *int) error {
	if n != nil && (*n < 1 || *n > MaxStatusPageConnections) {
		err := fmt.Errorf("status-page.max-connections-per-address must be from 1 to %d", MaxStatusPageConnections)
		return cfgval.Check(err.Error(), err)
	}
	return nil
}

// EffectiveMaxConnectionsPerAddress returns
// status-page.max-connections-per-address or its default.
func (s StatusPageConfig) EffectiveMaxConnectionsPerAddress() int {
	if s.MaxConnectionsPerAddress == nil {
		return DefaultStatusPageConnectionsPerAddress
	}
	return *s.MaxConnectionsPerAddress
}

// parseBootstrapConnectionsPerAddress reads the cleartext node (nil when
// unset) with the same rules as the decrypted config.
func parseBootstrapConnectionsPerAddress(node *yaml.Node) (int, error) {
	var s StatusPageConfig
	if node != nil {
		if isSOPSEncryptedScalar(node) {
			return 0, cfgval.Check(ErrBootstrapConnectionsEncrypted.Error(), ErrBootstrapConnectionsEncrypted)
		}
		if err := node.Decode(&s.MaxConnectionsPerAddress); err != nil {
			return 0, cfgval.Check("bootstrap yaml: status-page.max-connections-per-address must be a number", err)
		}
	}
	if err := validateConnectionsPerAddress(s.MaxConnectionsPerAddress); err != nil {
		return 0, err
	}
	return s.EffectiveMaxConnectionsPerAddress(), nil
}
