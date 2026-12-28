package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPolicyLibrary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "maintenance.dl")
	write := func(source string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	example := string(loadFilledExampleGatewayYAML(t))
	plain := []byte(strings.Replace(example, "\nclients:\n  claude:\n", "\npolicy-library:\n  files: [maintenance.dl]\n  groups:\n    tools: {title: Tools, icon: gh}\nclients:\n  claude:\n    policy: |\n      maintenance(\"acme/widgets\").\n", 1))
	const source = "# maintenance(Repo)\n# @group: tools\n# Inspect a repository.\ngh_read_repo(Repo) :- maintenance(Repo)."
	write(source)
	if _, err := ParseStrict(plain); err == nil {
		t.Fatal("loaded a file without an operator configuration directory")
	}
	first, err := parseStrict(plain, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(first.ClientPolicy("claude"), "gh_read_repo.dl") || !strings.Contains(first.Library.Documentation(), "Inspect a repository.") || strings.Contains(first.Clients["claude"].Policy, ".dl") {
		t.Fatal("configured policy was not linked or its source was overwritten")
	}
	if got, err := first.ObserveHelpers(dir); err != nil || got != first.HelperDigest() {
		t.Fatal("wrong observed digest")
	}
	write(strings.Replace(source, "# @group", "# @risk: low\n# @group", 1))
	rated, err := parseStrict(plain, dir)
	if err != nil {
		t.Fatal(err)
	}
	display := first.WithHelperDisplay(rated)
	if first.SourceDigest() != rated.SourceDigest() || first.HelperDigest() == rated.HelperDigest() ||
		display.HelperDigest() != rated.HelperDigest() || display.Library != rated.Library {
		t.Fatal("ratings should update the display and watcher without changing approval validity")
	}
	write("# maintenance(Repo)\ndeny() :- maintenance(Repo), request(\"gh.read\", Repo).")
	if got, err := first.ObserveHelpers(dir); err != nil || got == first.HelperDigest() {
		t.Fatal("file edit went unnoticed")
	}
	second, err := parseStrict(plain, dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.SourceDigest() == second.SourceDigest() || first.ClientPolicy("claude") == second.ClientPolicy("claude") || !strings.Contains(first.ClientPolicy("claude"), "gh_read_repo.dl") {
		t.Fatal("file edit did not create an independent snapshot")
	}
	write("bad")
	if _, err := parseStrict(plain, dir); err == nil || !strings.Contains(err.Error(), "maintenance.dl") {
		t.Fatalf("invalid reload: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := first.ObserveHelpers(dir); err == nil {
		t.Fatal("missing file went unnoticed")
	}
}

func TestPolicyLibraryPaths(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "example.dl")
	if err := os.WriteFile(outside, []byte("# example()\nallow() :- example()."), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "example.dl")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "valid.dl"), []byte("# valid()\nallow() :- valid()."), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder.dl"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]string{{outside}, {"../example.dl"}, {"example.dl"}, {"folder.dl"}, {"valid.dl", "valid.dl"}, {"foo.md"}} {
		c := Config{PolicyLibrary: PolicyLibraryConfig{Files: list}}
		if err := c.loadLibrary(dir); err == nil {
			t.Fatalf("accepted %v", list)
		}
	}
}
