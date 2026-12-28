package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/gitident"
	"github.com/zksecurity/baxter/internal/gwclient"
)

func printControlAPIError(stderr io.Writer, prefix string, err error, isRequestSubmission bool) {
	var apiErr *gwclient.RemoteAPIError
	if errors.As(err, &apiErr) && len(apiErr.Pairs) > 0 {
		retry := ""
		if apiErr.Status == http.StatusTooManyRequests && apiErr.RetryAfter > 0 {
			retry = fmt.Sprintf(" (retry after %ds)", apiErr.RetryAfter)
		}
		if isRequestSubmission {
			fmt.Fprintf(stderr, "%s: request rejected; nothing was changed%s\n", prefix, retry)
		} else {
			fmt.Fprintf(stderr, "%s: rejected%s\n", prefix, retry)
		}
		for _, issue := range apiErr.Pairs {
			msg := gwclient.SanitizeDisplayText(issue.Message)
			if msg == "" {
				msg = "rejected by Baxter"
			}
			code := sanitizeIssueCode(issue.DisplayCode())
			if code != "" {
				fmt.Fprintf(stderr, "pair[%d] (%s): %s\n", issue.Index, code, msg)
			} else {
				fmt.Fprintf(stderr, "pair[%d]: %s\n", issue.Index, msg)
			}
			if name := gwclient.SanitizeDisplayText(issue.Capability); name != "" {
				fmt.Fprintf(stderr, "  capability: %s\n", name)
			}
			if pair := gwclient.SanitizeDisplayText(issue.Pair); pair != "" {
				fmt.Fprintf(stderr, "  pair: %s\n", pair)
			}
			if sug := gwclient.SanitizeDisplayText(issue.Suggestion); sug != "" {
				fmt.Fprintf(stderr, "  suggestion: %s\n", sug)
			}
			if alt := issue.AlternativeHint(); alt != "" {
				fmt.Fprintf(stderr, "  alternative: %s\n", alt)
			}
			if usage := gwclient.SanitizeDisplayText(issue.Usage); usage != "" {
				fmt.Fprintf(stderr, "  usage: %s\n", usage)
			}
		}
		return
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "%s: interrupted\n", prefix)
		return
	}
	if apiErr != nil && apiErr.Status == http.StatusTooManyRequests && apiErr.RetryAfter > 0 {
		fmt.Fprintf(stderr, "%s: %s (retry after %ds)\n", prefix, gwclient.FormatClientError(apiErr), apiErr.RetryAfter)
		return
	}
	fmt.Fprintf(stderr, "%s: %s\n", prefix, gwclient.FormatClientError(err))
}

func sanitizeIssueCode(code string) string {
	if code == "" || len(code) > 64 {
		return ""
	}
	for _, r := range code {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return ""
		}
	}
	return code
}

func printRequestView(w io.Writer, view gwclient.RequestView, includeID bool) {
	if includeID {
		fmt.Fprintf(w, "request_id: %s\n", gwclient.SanitizeDisplayText(view.RequestID))
	}
	if view.IntentID != "" {
		fmt.Fprintf(w, "intent_id: %s\n", gwclient.SanitizeDisplayText(view.IntentID))
	}
	if view.PendingID != "" {
		fmt.Fprintf(w, "pending_id: %s\n", gwclient.SanitizeDisplayText(view.PendingID))
	}
	fmt.Fprintf(w, "status: %s\n", gwclient.SanitizeDisplayText(string(view.Status)))
	if view.Status == gwclient.RequestStatePending && view.ApprovalURL != "" {
		fmt.Fprintf(w, "approval_url: %s\n", gwclient.SanitizeDisplayText(view.ApprovalURL))
	}
	if !view.CreatedAt.IsZero() {
		fmt.Fprintf(w, "created_at: %s\n", view.CreatedAt.UTC().Format(time.RFC3339))
	}
	if !view.ExpiresAt.IsZero() {
		fmt.Fprintf(w, "expires_at: %s\n", view.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if view.TerminalAt != nil && !view.TerminalAt.IsZero() {
		fmt.Fprintf(w, "terminal_at: %s\n", view.TerminalAt.UTC().Format(time.RFC3339))
	}
	if view.TerminalReason != "" {
		fmt.Fprintf(w, "terminal_reason: %s\n", gwclient.SanitizeDisplayText(view.TerminalReason))
	}
}
func formatLiveGrantLine(g gwclient.RequestPairResult) string {
	var parts []string
	if g.GrantID != "" {
		parts = append(parts, gwclient.SanitizeDisplayText(g.GrantID))
	}
	parts = appendGrantDescriptor(parts, g)
	parts = appendGrantTerms(parts, g)
	return strings.Join(parts, " ")
}

func appendGrantDescriptor(parts []string, grant gwclient.RequestPairResult) []string {
	parts = append(parts, gwclient.SanitizeDisplayText(grant.Permission))
	if grant.Target != "" {
		parts = append(parts, gwclient.EscapeDisplayName(grant.Target))
	}
	if grant.Scope != nil && len(*grant.Scope) > 0 {
		clean := make([]string, len(*grant.Scope))
		for i, s := range *grant.Scope {
			clean[i] = gwclient.SanitizeDisplayText(s)
		}
		parts = append(parts, "scope="+strings.Join(clean, ","))
	}
	return parts
}

func appendGrantTerms(parts []string, grant gwclient.RequestPairResult) []string {
	if grant.Lifetime != "" {
		parts = append(parts, "lifetime="+gwclient.SanitizeDisplayText(grant.Lifetime))
	}
	if grant.AccessDuration != "" && grant.AccessDuration != grant.Lifetime {
		parts = append(parts, "duration="+gwclient.SanitizeDisplayText(grant.AccessDuration))
	}
	parts = append(parts, fmt.Sprintf("refresh=%t", grant.Refresh))
	if grant.MaxLifetime != "" {
		parts = append(parts, "max_lifetime="+gwclient.SanitizeDisplayText(grant.MaxLifetime))
	}
	if grant.ExpiresAt != nil && !grant.ExpiresAt.IsZero() {
		parts = append(parts, "expires_at="+grant.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if grant.Deadline != nil && !grant.Deadline.IsZero() && (grant.ExpiresAt == nil || !grant.Deadline.Equal(*grant.ExpiresAt)) {
		parts = append(parts, "deadline="+grant.Deadline.UTC().Format(time.RFC3339))
	}
	if grant.MaxRedemptions > 0 {
		parts = append(parts, fmt.Sprintf("max_redemptions=%d", grant.MaxRedemptions))
	}
	if grant.RemainingRedemptions != nil {
		parts = append(parts, fmt.Sprintf("remaining_redemptions=%d", *grant.RemainingRedemptions))
	}
	if grant.RawDeliverable && grant.Permission != "token:raw" {
		parts = append(parts, "raw_deliverable=true")
	}
	return parts
}

func printOverallStatus(w io.Writer, caps gwclient.CapabilitiesResponse, reqs []gwclient.RequestView, full bool) {
	fmt.Fprintf(w, "name: %s\n", gwclient.SanitizeDisplayText(caps.Name))
	fmt.Fprintf(w, "client: %s\n", gwclient.SanitizeDisplayText(caps.Client))
	fmt.Fprintf(w, "principal_id: %s\n", gwclient.SanitizeDisplayText(caps.PrincipalID))
	if !caps.NotAfter.IsZero() {
		fmt.Fprintf(w, "not_after: %s\n", caps.NotAfter.UTC().Format(time.RFC3339))
	}
	if !caps.EnrollmentExpiresAt.IsZero() {
		fmt.Fprintf(w, "enrollment_expires_at: %s\n", caps.EnrollmentExpiresAt.UTC().Format(time.RFC3339))
	}

	if full {
		printClientPolicy(w, caps.Policy)
	}
	fmt.Fprintf(w, "requests: %d\n", len(reqs))
	for _, r := range reqs {
		var parts []string
		parts = append(parts,
			gwclient.SanitizeDisplayText(r.RequestID),
			gwclient.SanitizeDisplayText(string(r.Status)),
		)
		if r.IntentID != "" {
			parts = append(parts, "intent_id="+gwclient.SanitizeDisplayText(r.IntentID))
		}
		if !r.CreatedAt.IsZero() {
			parts = append(parts, "created_at="+r.CreatedAt.UTC().Format(time.RFC3339))
		}
		if r.Status == gwclient.RequestStatePending && r.ApprovalURL != "" {
			parts = append(parts, "approval_url="+gwclient.SanitizeDisplayText(r.ApprovalURL))
		}
		if r.TerminalReason != "" {
			parts = append(parts, "terminal_reason="+gwclient.SanitizeDisplayText(r.TerminalReason))
		}
		fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
	}
}

func printReleaseResponse(w io.Writer, res gwclient.ReleaseResponse) {
	fmt.Fprintf(w, "released_grants: %d\n", len(res.ReleasedGrantIDs))
	for _, id := range res.ReleasedGrantIDs {
		fmt.Fprintf(w, "  %s\n", gwclient.SanitizeDisplayText(id))
	}
	fmt.Fprintf(w, "remaining_grants: %d\n", len(res.Remaining))
	for _, g := range res.Remaining {
		fmt.Fprintf(w, "  %s\n", formatLiveGrantLine(g))
	}
}

func printCapabilities(w io.Writer, caps gwclient.CapabilitiesResponse) {
	fmt.Fprintf(w, "services: %s\n", gwclient.SanitizeDisplayText(strings.Join(caps.Services, ", ")))
	fmt.Fprintf(w, "name: %s\n", gwclient.SanitizeDisplayText(caps.Name))
	fmt.Fprintf(w, "client: %s\n", gwclient.SanitizeDisplayText(caps.Client))
	printClientPolicy(w, caps.Policy)
	fmt.Fprintf(w, "principal_id: %s\n", gwclient.SanitizeDisplayText(caps.PrincipalID))
	if caps.BranchPrefix != "" {
		fmt.Fprintf(w, "branch_prefix: %s\n", gwclient.SanitizeDisplayText(caps.BranchPrefix))
	}
	if !caps.EnrolledAt.IsZero() {
		fmt.Fprintf(w, "enrolled_at: %s\n", caps.EnrolledAt.UTC().Format(time.RFC3339))
	}
	if !caps.NotBefore.IsZero() {
		fmt.Fprintf(w, "not_before: %s\n", caps.NotBefore.UTC().Format(time.RFC3339))
	}
	if !caps.NotAfter.IsZero() {
		fmt.Fprintf(w, "not_after: %s\n", caps.NotAfter.UTC().Format(time.RFC3339))
	}
	if !caps.EnrollmentExpiresAt.IsZero() {
		fmt.Fprintf(w, "enrollment_expires_at: %s\n", caps.EnrollmentExpiresAt.UTC().Format(time.RFC3339))
	}

	if caps.Agent != nil && caps.Agent.HTTPSOrigin != "" {
		fmt.Fprintf(w, "https_origin: %s\n", gwclient.SanitizeDisplayText(caps.Agent.HTTPSOrigin))
	}
	if caps.CommitIdentity != nil {
		fmt.Fprintf(w, "commit_identity: %s <%s>\n",
			gwclient.SanitizeDisplayText(caps.CommitIdentity.Name),
			gwclient.SanitizeDisplayText(caps.CommitIdentity.Email),
		)
	}
	if caps.SigningPublicKey != "" {
		fmt.Fprintf(w, "signing_public_key: %s\n", gwclient.SanitizeDisplayText(caps.SigningPublicKey))
		if caps.CommitIdentity != nil && gitident.Valid(caps.CommitIdentity.Name, caps.CommitIdentity.Email) == nil {
			fmt.Fprintf(w, "git_signing_config: git config --global gpg.format ssh && git config --global user.signingKey %s\n", gwclient.GitSigningKeySentinel)
			if isSafeShellIdentity(caps.CommitIdentity.Name) && isSafeShellIdentity(caps.CommitIdentity.Email) {
				fmt.Fprintf(w, "git_signing_oneshot: bx git -c gpg.format=ssh -c user.signingKey=%s -c user.name=%s -c user.email=%s commit -S -m \"...\"\n",
					gwclient.GitSigningKeySentinel,
					shellSingleQuote(caps.CommitIdentity.Name),
					shellSingleQuote(caps.CommitIdentity.Email),
				)
			}
		}
	}

	for _, box := range caps.Boxes {
		fmt.Fprintf(w, "box: %s (%s)\n", gwclient.SanitizeDisplayText(box.Name), gwclient.SanitizeDisplayText(strings.Join(box.Accounts, ", ")))
	}
	for _, project := range caps.HetznerProjects {
		fmt.Fprintf(w, "hetzner_project: %s\n", gwclient.SanitizeDisplayText(project.Name))
	}
	for _, repo := range caps.RepoPolicies {
		fmt.Fprintf(w, "github_repo: %s\n", gwclient.SanitizeDisplayText(repo.Repo))
	}
	for _, secret := range caps.Secrets {
		fmt.Fprintf(w, "secret: %s\n", gwclient.SanitizeDisplayText(secret.Name))
	}
	if caps.Cloudflare != nil {
		for _, scope := range caps.Cloudflare.Scopes {
			fmt.Fprintf(w, "cloudflare_scope: %s\n", gwclient.SanitizeDisplayText(scope.Name))
		}
	}
}
func shellSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// isSafeShellIdentity reports whether s is valid UTF-8 free of control,
// bidirectional format, line/paragraph separator (Zl/Zp), variation selector,
// and default-ignorable runes, so it can be emitted verbatim inside single
// quotes without terminal injection, line splitting, or display-escaping
// corruption (preserving backslashes and U+00A0).
func isSafeShellIdentity(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) ||
			unicode.Is(unicode.Zp, r) ||
			unicode.Is(unicode.Variation_Selector, r) ||
			unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			return false
		}
	}
	return true
}
