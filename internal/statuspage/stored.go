package statuspage

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

type storedViewData struct {
	pageData
	Snapshot             *credservice.StatusSnapshot
	Applications, Baxter []credentialRow
	Clients              []*clientGroup
	Tokenized            []credservice.StoredSecretView
	CanToggle            bool
}

type credentialRow struct {
	Name, Use string
	LastUsed  time.Time
}

// Keep the name used to look up activity separate from the label. An
// operator can register a secret with the same name as a built-in key.
func credentialRows(snap *credservice.StatusSnapshot) (apps, baxter []credentialRow) {
	for _, row := range snap.Credentials {
		if strings.HasPrefix(row.Name, "secret:") || strings.HasPrefix(row.Name, "box:") {
			continue // Show these once, with their delivery or account details.
		}
		item := credentialRow{Name: row.Name, LastUsed: snap.CredentialUsage[row.Name]}
		switch row.Name {
		case "idp_client_secret":
			item.Use = "Dashboard login"
		case "agent_identity_ca":
			item.Use = "Agent certificates"
		case config.DeciderCredentialName:
			item.Use = "Policy agent"
		case config.SlackThreadsCredentialName:
			item.Use = "Slack threads"
		case config.SlackAlertsCredentialName:
			item.Use = "Slack alerts"
		default:
			item.Use = cmp.Or(map[string]string{
				"github-access-token": "GitHub API", "ssh-private-key": "Git over SSH",
				"ssh-signing-key": "Git signing", "cloudflare-api-token": "Cloudflare API",
				"aws-access-key": "AWS API", "aws-credential-chain": "AWS STS",
				"hetzner-project-token": "Hetzner API",
			}[row.Type], row.Type)
			apps = append(apps, item)
			continue
		}
		baxter = append(baxter, item)
	}
	for _, secret := range snap.Secrets {
		use := "Proxy only"
		if secret.Raw {
			use = "Direct to agent"
			if len(secret.Destinations) > 0 {
				use += " or via proxy"
			}
		}
		apps = append(apps, credentialRow{secret.Name, use, snap.CredentialUsage["secret:"+secret.Name]})
	}
	slices.SortStableFunc(apps, func(a, b credentialRow) int { return strings.Compare(a.Name, b.Name) })
	return apps, baxter
}

func (h *Handler) renderStored(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	views, err := h.svc.StoredSecrets(h.actorCtx(r, sess))
	if err != nil {
		if errors.Is(err, credservice.ErrLocked) && h.svc.HasUnlock() {
			h.renderUnlock(w, r, sess, http.StatusOK, "")
			return
		}
		h.renderError(w, r, sess, http.StatusServiceUnavailable, "Stored secrets are temporarily unavailable. Reload the page to try again.")
		return
	}
	page, ok := h.authPage(w, r, sess, "Credentials")
	if !ok {
		return
	}
	page.Navigation = "secrets"
	snap, err := h.svc.StatusSnapshot(h.actorCtx(r, sess))
	var clients []*clientGroup
	var apps, baxter []credentialRow
	if err == nil && snap != nil {
		clients = h.clientGroups(snap, nil)
		apps, baxter = credentialRows(snap)
	}
	renderPage(w, http.StatusOK, h.storedTmpl, storedViewData{
		Applications: apps, Baxter: baxter,
		Snapshot: snap, Clients: clients, pageData: page, Tokenized: views,
		CanToggle: h.svc.CanRevokeAll(sess.sub, sess.groups),
	})
}

// The caller checked the owner role. The service rechecks it on the live
// session before mutating anything. A switch always names exactly one row.
func (h *Handler) handleStoredToggle(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	if r.Method != http.MethodPost {
		h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		return
	}
	if !h.readActionForm(w, r, sess, 4096) {
		return
	}
	creatorID := r.PostForm.Get("creator_id")
	id, err := secretpolicy.ParseStoredRef(r.PostForm.Get("ref"))
	if err != nil || id == "" || creatorID == "" || len(r.PostForm["ref"]) != 1 || len(r.PostForm["creator_id"]) != 1 {
		h.renderError(w, r, sess, http.StatusBadRequest, "Choose one stored credential.")
		return
	}
	err = h.svc.SetStoredEnabled(h.actorCtx(r, sess), creatorID, id, r.URL.Path == "/secrets/enable", sess.sub, sess.groups)
	switch {
	case err == nil:
		http.Redirect(w, r, "/secrets", http.StatusSeeOther)
	case errors.Is(err, credservice.ErrApproverSessionEnded):
		h.rejectUnauthenticated(w, r)
	case errors.Is(err, credservice.ErrNotAuthorized):
		h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
	case errors.Is(err, credservice.ErrStoredSecretGone):
		h.renderError(w, r, sess, http.StatusNotFound, "This credential no longer exists.")
	default:
		h.renderError(w, r, sess, http.StatusInternalServerError, "Baxter could not change this credential. Try again.")
	}
}
