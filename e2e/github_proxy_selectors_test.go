//go:build e2e

package e2e_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// scopedForkSelectors selects pull request 42 by its branch in the fork of octo,
// which the agent has no grant for, and runs commands in a checkout of the fork.
func scopedForkSelectors(t *testing.T, run func(...string) commandResult, work string, env []string, gw string, editedPR *atomic.Pointer[map[string]string]) {
	const repo = "Acme/widgets"
	const edit = "pr edit octo:patch-1 -t Fixture"
	for _, tc := range []struct{ cmd, want string }{
		{"pr view octo:patch-1", "number:\t42"},
		{"pr view octo:patch-1 --json number --jq .number", "42"},
		{"pr comment octo:patch-1 -b Text", "/pull/42#issuecomment-2"},
		{edit, "/pull/42"},
		{"pr list --head patch-1", "octo:patch-1"},
		{"pr view octo:patch-1 --json headRepository,headRepositoryOwner --jq [.headRepository,.headRepositoryOwner.login]", `[null,"octo"]`},
	} {
		t.Run("fork "+tc.cmd, func(t *testing.T) {
			got := run(append(strings.Fields(tc.cmd), "-R", repo)...)
			if got.code != 0 || !strings.Contains(got.out, tc.want) || strings.Contains(got.out, "widgets-fork") {
				t.Errorf("want %q, got %+v", tc.want, got)
			}
			if tc.cmd == edit {
				if got := editedPR.Load(); got == nil || (*got)["title"] != "Fixture" {
					t.Error("the edit by fork branch did not reach GitHub")
				}
			}
		})
	}
	for _, selector := range []string{"other:patch-1", "patch-1"} {
		if got := run("pr", "view", selector, "-R", repo); got.code == 0 || !strings.Contains(got.err, "no pull requests found") {
			t.Errorf("pr view %s: %+v", selector, got)
		}
	}

	checkout := filepath.Join(work, "fork")
	if err := os.Mkdir(checkout, 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q", "-b", "patch-1"},
		{"remote", "add", "upstream", "https://github.com/" + repo + ".git"},
		{"remote", "add", "origin", "https://github.com/octo/widgets-fork.git"},
		{"config", "branch.patch-1.remote", "origin"},
		{"config", "branch.patch-1.merge", "refs/heads/patch-1"},
	} {
		if got := runCommand(t, checkout, env, "/usr/bin/git", args...); got.code != 0 {
			t.Fatalf("git %v: %+v", args, got)
		}
	}
	for _, cmd := range []string{"pr view", "pr comment -b Text", "pr edit -t Fixture"} {
		t.Run("fork checkout "+cmd, func(t *testing.T) {
			if got := runCommand(t, checkout, env, gw, append([]string{"gh"}, strings.Fields(cmd)...)...); got.code != 0 || !strings.Contains(got.out, "42") {
				t.Errorf("got %+v", got)
			}
		})
	}

	// In a terminal, gh first asks GitHub about the remotes.
	for _, cmd := range []string{"issue list", "pr view", "run list", "release view", "issue create -t Hello -b Text", "repo set-default " + repo, "pr create -t Hello -b Text -R " + repo} {
		t.Run("terminal "+cmd, func(t *testing.T) {
			got := runCommandTerminal(t, true, checkout, env, gw, append([]string{"gh"}, strings.Fields(cmd)...)...)
			if all := got.out + got.err; got.code == 0 || strings.Count(all, "Pass -R OWNER/REPO or set GH_REPO=OWNER/REPO.") != 1 ||
				strings.Contains(all, "github:api") || strings.Contains(all, "bx add") || strings.Contains(all, "bx intent") {
				t.Errorf("got %+v", got)
			}
		})
	}
	for _, tc := range []struct{ cmd, want string }{
		{"issue list -R " + repo, "Second fixture issue"},
		{"pr create -t Hello -b Text --base main --head topic -R " + repo, "/pull/42"},
	} {
		if got := runCommandTerminal(t, true, checkout, env, gw, append([]string{"gh"}, strings.Fields(tc.cmd)...)...); got.code != 0 || !strings.Contains(got.out, tc.want) {
			t.Errorf("%s in a terminal: %+v", tc.cmd, got)
		}
	}
	named := append(slices.Clone(env), "GH_REPO="+repo, "GH_PAGER=cat")
	if got := runCommandTerminal(t, true, checkout, named, gw, "gh", "pr", "view", "--json", "number"); got.code != 0 || !strings.Contains(got.out, "42") {
		t.Errorf("pr view with GH_REPO in a terminal: %+v", got)
	}
}

// Nothing may tell a number of another kind from one that does not exist.
func scopedNotFound(t *testing.T, run func(...string) commandResult, transferred *atomic.Bool) {
	const hint = "If this is a pull request, use bx gh pr"
	for _, tc := range []struct {
		cmd, other string
		hint       bool
	}{
		{"issue view", "42", true},
		{"issue comment -b Text", "42", true},
		{"pr view", "7", false},
		{"pr comment -b Text", "7", false},
	} {
		t.Run("not found "+tc.cmd, func(t *testing.T) {
			args := append(strings.Fields(tc.cmd), "-R", "Acme/widgets")
			missing, other := run(append(args, "404")...), run(append(args, tc.other)...)
			if missing.code == 0 || missing != other || !strings.Contains(missing.err, "did not find the requested scoped resource") || strings.Contains(missing.err, hint) != tc.hint {
				t.Errorf("missing number %+v, other kind %+v", missing, other)
			}
			if tc.hint {
				transferred.Store(true)
				defer transferred.Store(false)
				if moved := run(append(args, "7")...); moved != missing {
					t.Errorf("transferred issue %+v, missing number %+v", moved, missing)
				}
			}
		})
	}
}
