package server

import "testing"

func TestSecurityHeadersForDeclaredProfiles(t *testing.T) {
	tests := []struct {
		name    string
		profile HeaderProfile
		want    securityHeaderValues
	}{
		{
			name: "no declarations keep general audience defaults",
			want: securityHeaderValues{
				coop: "unsafe-none", coep: "unsafe-none", corp: "cross-origin",
				referrerPolicy: "strict-origin-when-cross-origin",
			},
		},
		{
			name:    "children tighten isolation and referrer",
			profile: HeaderProfile{Audience: "children"},
			want: securityHeaderValues{
				coop: "same-origin", coep: "unsafe-none", corp: "same-site",
				referrerPolicy: "no-referrer",
			},
		},
		{
			name:    "financial audience preserves authentication popups",
			profile: HeaderProfile{Audience: "financial"},
			want: securityHeaderValues{
				coop: "same-origin-allow-popups", coep: "require-corp", corp: "cross-origin",
				referrerPolicy: "no-referrer",
			},
		},
		{
			name:    "health and payment data tighten resource policy",
			profile: HeaderProfile{Compliance: []string{"HIPAA", "pci-dss"}, DataClass: []string{"phi", "cardholder"}},
			want: securityHeaderValues{
				coop: "same-origin", coep: "require-corp", corp: "same-origin",
				referrerPolicy: "no-referrer",
			},
		},
		{
			name: "shared memory requires cross-origin isolation",
			profile: HeaderProfile{
				UsesSharedArrayBuffer: true,
			},
			want: securityHeaderValues{
				coop: "same-origin", coep: "require-corp", corp: "cross-origin",
				referrerPolicy: "strict-origin-when-cross-origin",
			},
		},
		{
			name: "strictest combined declarations win",
			profile: HeaderProfile{
				Audience: "financial", Compliance: []string{"coppa", "ferpa"},
				DataClass: []string{"phi"}, UsesWasmThreads: true,
			},
			want: securityHeaderValues{
				coop: "same-origin", coep: "require-corp", corp: "same-origin",
				referrerPolicy: "no-referrer",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := securityHeadersForProfile(test.profile); got != test.want {
				t.Fatalf("securityHeadersForProfile() = %#v, want %#v", got, test.want)
			}
		})
	}
}
