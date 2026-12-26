package gitgw

import (
	"log/slog"
	"strings"

	"github.com/zksecurity/baxter/internal/auditlog"
)

// logPushActions writes one debug entry for each ref of a push: what the agent
// asked for, also if it was refused. git_op leaves these names out, as they come
// from the caller. The operator turns this on with -verbose.
func (h *Handler) logPushActions(client, session, grant string, parsed ParsedCommand, push *pushCommandList, decisions []pushRefDecision, result string, reason auditlog.DenialCode) {
	if !h.log.Enabled(slog.LevelDebug) {
		return
	}
	if push == nil || push.UpdateCount() == 0 {
		h.logAction(client, session, grant, parsed, "git.push", result, reason)
		return
	}
	push.ForEachUpdate(func(i int, oldOID, newOID, ref []byte) bool {
		if i == maxLoggedRefs { // git_op has the number of all
			return false
		}
		created, deleted := IsZeroOID(string(oldOID)), IsZeroOID(string(newOID))
		name, kind, operation := string(ref), "ref", "git.push"
		if tag, ok := strings.CutPrefix(name, "refs/tags/"); ok {
			name, kind = tag, "tag"
			switch {
			case deleted:
				operation = "git.delete_tag"
			case created:
				operation = "git.create_tag"
			default:
				operation = "git.move_tag"
			}
		} else if branch, ok := strings.CutPrefix(name, "refs/heads/"); ok {
			name, kind = branch, "branch"
			if deleted {
				operation = "git.delete_branch"
			}
		}
		refReason := reason
		if i < len(decisions) {
			refReason = decisions[i].Reason
		}
		h.logAction(client, session, grant, parsed, operation, result, refReason, kind, formatLoggedRef(name), "creates", created)
		return true
	})
}

func (h *Handler) logAction(client, session, grant string, parsed ParsedCommand, operation, result string, reason auditlog.DenialCode, extra ...any) {
	if !h.log.Enabled(slog.LevelDebug) {
		return
	}
	args := append([]any{"session", session, "grant", grant, "operation", operation, "target", formatLoggedRef(parsed.RepoSlug())}, extra...)
	args = append(args, "result", result)
	if !reason.IsZero() {
		args = append(args, "reason", reason)
	}
	_ = h.log.Emit(slog.LevelDebug, "action", appendClientAttr(client, args)...)
}
