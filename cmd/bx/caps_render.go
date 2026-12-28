package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/zksecurity/baxter/internal/gwclient"
)

type capsSummary struct {
	Name       string `json:"name"`
	Client     string `json:"client"`
	Policy     string `json:"policy"`
	Intents    bool   `json:"intents"`
	HistoryURL string `json:"history_url,omitempty"`
}

func summarizeCapabilities(caps gwclient.CapabilitiesResponse) capsSummary {
	return capsSummary{Name: caps.Name, Client: caps.Client, Policy: caps.Policy, Intents: caps.Intents, HistoryURL: caps.HistoryURL}
}
func printCapabilitySummary(w io.Writer, caps gwclient.CapabilitiesResponse) {
	fmt.Fprintf(w, "name: %s\nclient: %s\nintents: %t\n", gwclient.SanitizeDisplayText(caps.Name), gwclient.SanitizeDisplayText(caps.Client), caps.Intents)
	printHistoryURL(w, caps.HistoryURL)
	printClientPolicy(w, caps.Policy)
}
func printHistoryURL(w io.Writer, url string) {
	if url != "" {
		fmt.Fprintf(w, "history_url: %s\n", gwclient.SanitizeDisplayText(url))
	}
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
