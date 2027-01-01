// Package resources embeds the Baxter logos used by the owner UI.
package resources

import _ "embed"

// LogoSVG is the monochrome logo for light backgrounds.
//
//go:embed baxter.svg
var LogoSVG []byte

// LogoDarkSVG is the monochrome logo for dark backgrounds.
//
//go:embed baxter-dark.svg
var LogoDarkSVG []byte

//go:embed baxter-approved.svg
var ApprovedSVG []byte

//go:embed baxter-approved-dark.svg
var ApprovedDarkSVG []byte

//go:embed baxter-declined.svg
var DeclinedSVG []byte

//go:embed baxter-declined-dark.svg
var DeclinedDarkSVG []byte

//go:embed baxter-history.svg
var HistorySVG []byte

//go:embed baxter-history-dark.svg
var HistoryDarkSVG []byte

//go:embed baxter-policy.svg
var PolicySVG []byte

//go:embed baxter-policy-dark.svg
var PolicyDarkSVG []byte

//go:embed baxter-head.svg
var headSVG string
