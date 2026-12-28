package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/secret"
)

type DatabaseConfig struct {
	EncryptionKey secret.String `yaml:"encryption-key"`
}

// Key returns a fresh buffer for the caller to clear after opening the store.
func (d DatabaseConfig) Key() ([]byte, error) {
	s := strings.TrimSpace(d.EncryptionKey.Reveal())
	if s == "" {
		return nil, cfgval.Required("database.encryption-key")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(key) != 32 || len(s) != base64.StdEncoding.EncodedLen(32) {
		clear(key)
		const message = "database.encryption-key must be 32 bytes encoded as base64"
		return nil, cfgval.Check(message, errors.New(message))
	}
	return key, nil
}

// LegacySourceDigest is used only to authenticate approvals.v1 during import.
// Current approvals always bind to SourceDigest, including the database block.
func (c *Config) LegacySourceDigest() [32]byte { return c.legacyDigest }

// rc.3 authenticated the exact decrypted bytes, including whitespace. Allow
// the addition of exactly a two-line top-level database block. Leave every
// other byte, including the old tokenize settings and helper digest, alone.
func beforeDatabase(b []byte, root *yaml.Node, library, fallback [32]byte) [32]byte {
	for i := 0; i < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if k.Value != "database" {
			continue
		}
		if k.Column != 1 || v.Kind != yaml.MappingNode || len(v.Content) != 2 ||
			v.Content[0].Value != "encryption-key" || v.Content[0].Line != k.Line+1 || v.Content[1].Line != k.Line+1 {
			break
		}
		lines := bytes.SplitAfter(b, []byte("\n"))
		start := k.Line - 1
		if start < 0 || start+1 >= len(lines) || !bytes.Equal(bytes.TrimSpace(lines[start]), []byte("database:")) ||
			!bytes.Contains(lines[start+1], []byte(v.Content[1].Value)) {
			break
		}
		h := sha256.New()
		h.Write(library[:])
		for j, line := range lines {
			if j != start && j != start+1 {
				h.Write(line)
			}
		}
		return [32]byte(h.Sum(nil))
	}
	return fallback
}
