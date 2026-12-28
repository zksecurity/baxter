package config

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/zksecurity/baxter/internal/convscope"
)

// PolicyLibraryConfig is the operator's additional rules and UI grouping.
type PolicyLibraryConfig struct {
	Files  []string                   `yaml:"files,omitempty"`
	Groups map[string]convscope.Group `yaml:"groups,omitempty"`
}

// Only files explicitly listed by the operator are part of the library.
// Never discover policy instructions in the agent's working tree.
func (c *Config) helperFiles(dir string) (map[string]string, [32]byte, error) {
	var digest [32]byte
	if c == nil || len(c.PolicyLibrary.Files) == 0 {
		return nil, digest, nil
	}
	if dir == "" {
		return nil, digest, fmt.Errorf("policy-library requires a configuration directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, digest, err
	}
	defer root.Close()
	files := make(map[string]string)
	h := sha256.New()
	for _, path := range c.PolicyLibrary.Files {
		name := filepath.Base(path)
		if !filepath.IsLocal(path) || filepath.Ext(name) != ".dl" {
			return nil, digest, fmt.Errorf("policy-library: expected a relative .dl path, got %q", path)
		}
		if _, exists := files[name]; exists {
			return nil, digest, fmt.Errorf("policy-library: duplicate helper %q", name)
		}
		data, err := readHelper(root, path)
		if err != nil {
			return nil, digest, fmt.Errorf("policy-library: %s: %w", path, err)
		}
		files[name] = string(data)
		fmt.Fprintf(h, "%d:%s%d:", len(name), name, len(data))
		h.Write(data)
	}
	copy(digest[:], h.Sum(nil))
	return files, digest, nil
}

func readHelper(root *os.Root, path string) ([]byte, error) {
	info, err := root.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular file")
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, convscope.MaxPolicyBytes+1))
	if len(data) > convscope.MaxPolicyBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", convscope.MaxPolicyBytes)
	}
	return data, err
}

func (c *Config) loadLibrary(dir string) error {
	files, digest, err := c.helperFiles(dir)
	if err != nil || len(files) == 0 && len(c.PolicyLibrary.Groups) == 0 {
		return err
	}
	c.Library, err = convscope.NewLibrary(files, c.PolicyLibrary.Groups)
	if err != nil {
		return fmt.Errorf("policy-library: %w", err)
	}
	c.helperDigest = digest
	return nil
}

// HelperDigest identifies the files loaded with the active configuration.
func (c *Config) HelperDigest() [32]byte {
	if c == nil {
		return [32]byte{}
	}
	return c.helperDigest
}

// WithHelperDisplay returns an immutable copy with the new file fingerprints
// and presentation metadata, provided the rules and model instructions match.
// The watcher needs the new file fingerprints even for a purely visual edit.
func (c Config) WithHelperDisplay(next *Config) Config {
	if c.Library.Digest() == next.Library.Digest() {
		c.Library, c.helperDigest = next.Library, next.helperDigest
	}
	return c
}

// ObserveHelpers lets the config watcher detect edits without compiling rules.
func (c *Config) ObserveHelpers(dir string) ([32]byte, error) {
	_, digest, err := c.helperFiles(dir)
	return digest, err
}
