package statuspage

const (
	rawSecretWarningText = "When the agent redeems this grant, its process receives the secret value. It can be copied and used outside Baxter. Revoking access cannot recall copies. Rotate the secret to invalidate them."
	prApprovalWarning    = "Can approve pull requests."
)

// permissionWarning is one warning line generated once per pair and shared
// for a single active grant.
type permissionWarning struct {
	Target      string
	Prefix      string
	Code        string
	CodeBdi     bool
	Bold        string
	BoldClass   string
	Suffix      string
	Class       string
	SkipWithTip bool
}

func pairWarnings(row permissionRow) []permissionWarning {
	var out []permissionWarning
	switch {
	case row.DefaultBranch.IsDefault():
		if row.DefaultBranchPattern {
			if row.DefaultBranchName != "" {
				out = append(out, permissionWarning{
					Target: row.Target, Prefix: "Pattern can match the default branch (", Code: row.DefaultBranchName, Suffix: ").", Class: "danger-text",
				})
			} else {
				out = append(out, permissionWarning{
					Target: row.Target, Suffix: "Pattern can match the default branch.", Class: "danger-text",
				})
			}
		} else {
			out = append(out, permissionWarning{
				Target: row.Target, Suffix: "Default branch of this repository.", Class: "danger-text",
			})
		}
	case row.DefaultBranch.IsUnchecked():
		out = append(out, permissionWarning{
			Target: row.Target, Suffix: "Default branch: couldn't check", Class: "warning-text",
		})
	}
	if row.BranchOwner != "" {
		out = append(out, permissionWarning{
			Target: row.Target, Prefix: "Branch belongs to agent ", Code: row.BranchOwner, CodeBdi: true, Suffix: ".", Class: "danger-text",
		})
	}
	if row.AllowDelete {
		msg := "Allows deleting matching branches."
		if row.IsTag {
			msg = "Allows deleting matching tags."
		}
		out = append(out, permissionWarning{Target: row.Target, Suffix: msg, Class: "danger-text"})
	}
	if row.AllowUpdate {
		out = append(out, permissionWarning{Target: row.Target, Suffix: "Allows overwriting existing tags.", Class: "danger-text"})
	}
	if row.CanApprovePR {
		out = append(out, permissionWarning{Target: row.Target, Suffix: prApprovalWarning, Class: "warning-text"})
	}
	if row.StoredMissing {
		out = append(out, permissionWarning{Target: row.Target, Suffix: "No stored secret had this reference when the agent asked for it.", Class: "danger-text"})
	} else if row.StoredGone {
		out = append(out, permissionWarning{Target: row.Target, Suffix: "This stored secret has been deleted.", Class: "danger-text"})
	} else if row.Unverified {
		msg := row.RepoProblem
		if msg == "" {
			kind := row.EvidenceKind
			if kind == "" {
				kind = "Target"
			}
			msg = kind + " identity could not be verified."
		}
		out = append(out, permissionWarning{Target: row.Target, Suffix: msg, Class: "danger-text"})
	}
	if row.StoredRedeem && !row.StoredGone && row.StoredBy != "" {
		out = append(out, permissionWarning{Target: row.Target, Suffix: "The agent receives the secret value through bx run.", Class: "warning-text"})
	}
	if row.Raw {
		out = append(out, permissionWarning{
			Target: row.Target, Suffix: rawSecretWarningText, Class: "danger-text", SkipWithTip: true,
		})
	} else if row.RawDeliverable {
		out = append(out, permissionWarning{
			Target: row.Target,
			Suffix: "This secret can also be shared through a separate raw grant. This permission only forwards requests.",
			Class:  "warning-text",
		})
	}
	if row.FullAccessWarning != "" {
		out = append(out, permissionWarning{Suffix: row.FullAccessWarning, Class: "danger-text", SkipWithTip: true})
	} else if !row.Raw && row.Dangerous && !row.DefaultBranch.IsDefault() {
		out = append(out, permissionWarning{
			Target: row.Target,
			Suffix: "Dangerous permission: " + row.Action + ".",
			Class:  "danger-text",
		})
	}
	return out
}

// plainEntries lists inputs one row each, for a list whose rows could not
// be grouped by repository.
func plainEntries(inputs []permissionInput) []permissionEntry {
	entries := make([]permissionEntry, 0, len(inputs))
	for _, in := range inputs {
		r := in.Row
		entries = append(entries, permissionEntry{Row: &r})
	}
	return entries
}
