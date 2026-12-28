package config

import (
	"github.com/zksecurity/baxter/internal/cloudflare"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

type CapabilityRef struct {
	Name   string
	Target string
}

// IsZero reports whether r names no capability.
func (r CapabilityRef) IsZero() bool { return r.Name == "" }

func (r CapabilityRef) String() string {
	if r.Target == "" {
		return r.Name
	}
	return r.Name + "=" + r.Target
}

func (c *Config) Catalog() *grants.Catalog {
	if c.catalog != nil {
		return c.catalog
	}
	return c.buildCatalog()
}

func (c *Config) buildCatalog() *grants.Catalog {
	cat := &grants.Catalog{
		CloudflareScopes: cloudflare.CatalogScopes(c.Cloudflare),
		Boxes:            sshpolicy.CatalogBoxes(c.Boxes),
		Secrets:          secretpolicy.CatalogSecrets(c.Secrets),
		HetznerProjects:  hetznerpolicy.CatalogProjects(c.Hetzner),
	}
	for name, secret := range c.Secrets {
		if secret.Raw {
			if cat.RawSecrets == nil {
				cat.RawSecrets = make(map[string]struct{})
			}
			cat.RawSecrets[name] = struct{}{}
		}
	}
	return cat
}
