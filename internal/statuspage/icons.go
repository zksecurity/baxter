package statuspage

import (
	"html/template"
	"strings"

	"github.com/zksecurity/baxter/resources"

	"github.com/zksecurity/baxter/internal/auditlog/logpolicy"
	"github.com/zksecurity/baxter/internal/cloudflare"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func permissionIconKind(permission string) string {
	switch {
	case permission == logpolicy.PermLogs:
		return "baxter"
	case githubpolicy.IsPermission(permission), githubpolicy.IsProjectPermission(permission), permission == githubpolicy.PermAPI, permission == githubpolicy.PermGraphQL:
		return "github"
	case strings.HasPrefix(permission, "aws:"):
		return "aws"
	case strings.HasPrefix(permission, "hcloud:"), strings.HasPrefix(permission, "hetzner:"):
		return "hetzner"
	case cloudflare.IsPermission(permission):
		return "cloudflare"
	case permission == secretpolicy.PermTokenRaw, secretpolicy.IsStoredPermission(permission):
		return "secret-raw"
	case permission == secretpolicy.PermTokenUse:
		return "secret-api"
	case sshpolicy.IsSignPermission(permission):
		return "sign"
	case strings.HasPrefix(permission, sshpolicy.PermissionPrefix):
		return "ssh"
	default:
		return "generic"
	}
}

// lucide-static@1.89.0 (ISC): icons/x.svg
const revokeIconSVG = template.HTML(`<svg class="revoke-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>`)

func permissionIcon(kind string) template.HTML { return resources.PermissionIcon(kind) }
