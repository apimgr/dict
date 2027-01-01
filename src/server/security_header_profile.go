package server

import "strings"

// HeaderProfile carries the project declarations mirrored from IDEA.md.
type HeaderProfile struct {
	Audience              string
	Compliance            []string
	DataClass             []string
	UsesSharedArrayBuffer bool
	UsesWasmThreads       bool
	EmbedsThirdParty      bool
}

type securityHeaderValues struct {
	coop           string
	coep           string
	corp           string
	referrerPolicy string
}

func securityHeadersForProfile(profile HeaderProfile) securityHeaderValues {
	values := securityHeaderValues{
		coop:           "unsafe-none",
		coep:           "unsafe-none",
		corp:           "cross-origin",
		referrerPolicy: "strict-origin-when-cross-origin",
	}
	compliance := make(map[string]bool, len(profile.Compliance))
	for _, label := range profile.Compliance {
		compliance[strings.ToLower(strings.TrimSpace(label))] = true
	}
	dataClass := make(map[string]bool, len(profile.DataClass))
	for _, label := range profile.DataClass {
		dataClass[strings.ToLower(strings.TrimSpace(label))] = true
	}
	children := strings.EqualFold(strings.TrimSpace(profile.Audience), "children") || compliance["coppa"]
	financial := strings.EqualFold(strings.TrimSpace(profile.Audience), "financial") || compliance["glba"]
	pci := compliance["pci-dss"] || dataClass["cardholder"]
	phi := compliance["hipaa"] || dataClass["phi"]
	education := compliance["ferpa"] || dataClass["education_records"]

	if children || pci || profile.UsesSharedArrayBuffer || profile.UsesWasmThreads {
		values.coop = "same-origin"
	} else if financial {
		values.coop = "same-origin-allow-popups"
	}
	if pci || financial || profile.UsesSharedArrayBuffer || profile.UsesWasmThreads {
		values.coep = "require-corp"
	}
	if phi || education {
		values.corp = "same-origin"
	} else if children {
		values.corp = "same-site"
	}
	if children || pci || financial {
		values.referrerPolicy = "no-referrer"
	}
	return values
}
