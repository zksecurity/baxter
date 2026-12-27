// Package gitpolicy defines Git repository names shared by the SSH relay,
// policy evaluator and configuration.
package gitpolicy

import (
	"regexp"
	"strings"
)

const (
	GitHub    = "github.com"
	PermFetch = "git:fetch"
	PermPush  = "git:push"
)

var (
	label     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	component = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,254}$`)
)

// ValidHost accepts a canonical DNS name. Ports, users and alternate addresses
// belong in the operator's configuration, never in the agent's repository path.
func ValidHost(host string) bool {
	if len(host) > 253 || host == "bx.invalid" {
		return false
	}
	for part := range strings.SplitSeq(host, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

// ValidPath checks the relative path that will be passed to upload-pack or
// receive-pack. The transport suffix is not part of a policy name.
func ValidPath(path string) bool {
	if strings.HasSuffix(strings.ToLower(path), ".git") || len(path) > 1024 || !strings.Contains(path, "/") {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "." || part == ".." || !component.MatchString(part) {
			return false
		}
	}
	return true
}

// Canonical uses one spelling on all Git hosts. On a case-sensitive
// server the relay sends this same lowercase path to the upstream so a
// different spelling cannot select a different repository after approval.
func Canonical(repo string) string { return strings.ToLower(repo) }
