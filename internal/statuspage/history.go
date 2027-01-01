package statuspage

import (
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/credservice"
)

// Zero selects the history and positive numbers select immutable revisions.
const currentPolicy = -1

// historyPath accepts only canonical agent and revision URLs, including
// when these are used as the return destination after signing in.
func historyPath(path string) (string, int) {
	rest, ok := strings.CutPrefix(path, "/policy/")
	id, version, hasVersion := strings.Cut(rest, "/")
	if !ok || len(id) != 64 || strings.ToLower(id) != id {
		return "", 0
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", 0
	}
	if !hasVersion {
		return id, 0
	}
	if version == "current" {
		return id, currentPolicy
	}
	n, err := strconv.Atoi(version)
	if err != nil || n <= 0 || strconv.Itoa(n) != version {
		return "", 0
	}
	return id, n
}

type historyEntry struct {
	credservice.PolicyEvent
	Link     int
	Previous int
	Changes  []convscope.Change
}

type historyPage struct {
	pageData
	credservice.PolicyHistory
	ID      string
	Label   agentLabel
	Entries []historyEntry
}

func historyEntries(events []credservice.PolicyEvent) []historyEntry {
	entries := make([]historyEntry, 0, len(events))
	manual := make(map[int]bool)
	var previous credservice.PolicyEvent
	for _, event := range events {
		entry := historyEntry{PolicyEvent: event, Link: event.Revision}
		// Older gateways stored the outcome as "Instructions Changed".
		if event.Source == "Instructions Changed" || event.Source == "Policy Draft Discarded" {
			entry.Source = "Policy Draft Discarded"
			entry.Text = "The conversation changed while Baxter was writing this policy."
		}
		if event.Manual && event.Revision != 0 && !event.Pending {
			manual[event.Revision] = true
		} else if manual[event.RelatedRevision] {
			// A bounded history can lose the policy before its expiry event.
			entry.Link = event.RelatedRevision
		}
		// Owner-approved policies are independent of the model's policy.
		if event.Revision != 0 && !event.Manual && !event.Pending {
			if previous.Revision != 0 {
				entry.Previous = previous.Revision
				entry.Changes = convscope.Changes(previous.Policy, event.Policy)
			}
			previous = event
		}
		entries = append(entries, entry)
	}
	slices.Reverse(entries)
	return entries
}

func (h *Handler) renderPolicyHistory(w http.ResponseWriter, r *http.Request, sess *uiSession, id string, revision int) {
	if r.Method != http.MethodGet {
		h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		return
	}
	if !h.svc.CanViewSessions(sess.sub, sess.groups) {
		h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
		return
	}
	history, err := h.svc.PolicyHistory(h.actorCtx(r, sess), id, sess.sub)
	switch {
	case errors.Is(err, credservice.ErrNotAuthorized):
		h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
		return
	case errors.Is(err, credservice.ErrInvalidSession):
		h.renderError(w, r, sess, http.StatusNotFound, "This agent’s history is no longer available.")
		return
	case err != nil:
		h.renderError(w, r, sess, http.StatusServiceUnavailable, "The policy history is unavailable.")
		return
	}
	// Resolve the link when the owner opens it. A policy may have been
	// amended or withdrawn since the Agents page was rendered.
	if revision == currentPolicy {
		revision = history.Current
		if revision == 0 {
			h.renderError(w, r, sess, http.StatusNotFound, "This agent has no active policy.")
			return
		}
	}
	if revision != 0 {
		for _, event := range history.Events {
			if event.Revision != revision || event.Pending {
				continue
			}
			page, ok := h.authPage(w, r, sess, "Policy")
			if !ok {
				return
			}
			page.Navigation = "policy"
			page.Script = "/static/policy.js?v=" + assetVersion(convscope.PolicyJS)
			policy := convscope.PolicyPage{Library: history.Library, Agent: history.Agent, Prefix: "agent/" + history.Agent + "/", Policy: event.Policy}
			renderPage(w, http.StatusOK, policyTemplate, struct {
				pageData
				Label agentLabel
				View  convscope.PolicyView
			}{page, h.label(history.Agent, page, h.svc.CanRevokeAll(sess.sub, sess.groups)), policy.View()})
			return
		}
		h.renderError(w, r, sess, http.StatusNotFound, "This policy version is unavailable.")
		return
	}
	if version := r.Header.Get("X-Baxter-History"); version != "" {
		if version == strconv.FormatUint(history.Sequence, 10) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Only replace the timeline. Polling should not issue new form tokens.
		renderPage(w, http.StatusOK, historyTemplate.Lookup("timeline"), historyPage{PolicyHistory: history, ID: id, Entries: historyEntries(history.Events)})
		return
	}
	page, ok := h.authPage(w, r, sess, "History")
	if !ok {
		return
	}
	page.Navigation = "history"
	page.Script = "/static/history.js?v=" + assetVersion(historyJS)
	renderPage(w, http.StatusOK, historyTemplate, historyPage{page, history, id, h.label(history.Agent, page, h.svc.CanRevokeAll(sess.sub, sess.groups)), historyEntries(history.Events)})
}

var historyTemplate = parsePage("history", historyHTML+convscope.PolicyViews)
var policyTemplate = parsePage("policy", policyHTML+convscope.PolicyViews)

const policyHTML = `
{{template "head" .}}
{{template "bar" .}}
<main class="wrap history policy">
  <div class="page-heading"><h1>{{.Title}}</h1></div>
  {{if .Label.Editable}}<script defer src="{{asset "/static/rename.js"}}"></script>{{end}}
  {{template "agentSummary" .Label}}
  {{template "policyViews" .View}}
</main>
</body></html>
`

const historyHTML = `
{{template "head" .}}
{{template "bar" .}}
{{if .Label.Editable}}<script defer src="{{asset "/static/rename.js"}}"></script>{{end}}
<main class="wrap history">
  <div class="page-heading"><h1>{{.Title}}</h1></div>
  {{template "agentSummary" .Label}}
  {{template "timeline" .}}
</main>
</body></html>
{{define "timeline"}}
<div data-history="{{.Sequence}}">
  <ol class="timeline" aria-label="Policy history, newest first">
    {{range .Entries}}
    <li class="timeline-item{{if .Pending}} timeline-writing{{else if .Revision}} timeline-policy{{end}}">
      <div class="timeline-head">
        {{if .Pending}}<strong role="status">Policy<span class="sr-only"> in progress</span></strong>
        {{else if .Revision}}<strong>{{if .Manual}}Manual Policy{{else}}Policy{{end}}</strong>
        {{else if .Operation}}<strong>Requested <code><bdi>{{.Operation}}</bdi></code></strong>{{else}}<strong>{{.Source}}</strong>{{end}}
        {{with .Origin}}<span class="timeline-source">{{.}}</span>{{end}}
        <time datetime="{{.At.UTC.Format "2006-01-02T15:04:05Z"}}">{{date .At}}</time>
      </div>
      {{if .Request}}<details class="timeline-diff request-details" data-event="request-{{.Key}}">
        <summary><span class="when-closed">Show More</span><span class="when-open">Show Less</span></summary>
        <pre class="code request-code"><bdi>{{range highlight .Request}}{{if eq .Text ")"}}<span class="close-call">)</span>{{else if eq .Text " "}}<span class="arg-space"> </span>{{else if .Kind}}<span class="{{.Kind}}">{{.Text}}</span>{{else}}{{.Text}}{{end}}{{end}}</bdi></pre>
      </details>{{end}}
      {{if .Text}}<p class="timeline-text"><bdi>{{.Text}}</bdi></p>{{end}}
      {{if and .Link (not .Pending)}}<div class="timeline-actions">
        <a class="timeline-view" href="/policy/{{$.ID}}/{{.Link}}"{{if .Revision}} aria-label="View Policy from {{date .At}}"{{end}}>View Policy</a>
      {{if .Previous}}
      {{if .Changes}}<details class="timeline-diff" data-event="policy-{{.Revision}}">
        <summary><span class="when-closed">Show Changes</span><span class="when-open">Hide Changes</span></summary>
        <ol class="code diff" aria-label="Changes from the previous policy">{{range .Changes}}
          <li class="{{if not .Before}}added{{else if not .After}}removed{{else if .Gap}}after-gap{{end}}">
            <span class="diff-sign">{{if not .Before}}+{{else if not .After}}−{{end}}</span><code><bdi>{{template "code" .Code}}</bdi></code></li>{{end}}
        </ol>
      </details>{{else}}<p class="muted">No changes.</p>{{end}}
      {{end}}
      </div>{{end}}
    </li>
    {{else}}<li class="muted">No messages or policy changes yet.</li>{{end}}
  </ol>
  {{if .Truncated}}<p class="notice">Earlier activity has been omitted.</p>{{end}}
</div>
{{end}}
`
