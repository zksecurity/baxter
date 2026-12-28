package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/zksecurity/baxter/internal/gwclient"
)

type capsSummary struct {
	Name    string `json:"name"`
	Client  string `json:"client"`
	Policy  string `json:"policy"`
	Intents bool   `json:"intents"`
}

func summarizeCapabilities(caps gwclient.CapabilitiesResponse) capsSummary {
	return capsSummary{Name: caps.Name, Client: caps.Client, Policy: caps.Policy, Intents: caps.HasAutoRules}
}
func printCapabilitySummary(w io.Writer, caps gwclient.CapabilitiesResponse) {
	fmt.Fprintf(w, "name: %s\nclient: %s\nintents: %t\n", gwclient.SanitizeDisplayText(caps.Name), gwclient.SanitizeDisplayText(caps.Client), caps.HasAutoRules)
	printClientPolicy(w, caps.Policy)
}
func printClientPolicy(w io.Writer, policy string) {
	if policy == "" {
		fmt.Fprintln(w, "policy: no access")
		return
	}
	fmt.Fprintln(w, "policy:")
	for _, line := range strings.Split(strings.TrimSuffix(policy, "\n"), "\n") {
		fmt.Fprintf(w, "  %s\n", gwclient.SanitizeDisplayText(line))
	}
}
