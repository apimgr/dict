package server

import (
	"net/http/httptest"
	"testing"
)

func TestOwnerCookieSecureOverlayRules(t *testing.T) {
	const i2pAddress = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.b32.i2p"
	const onionAddress = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion"

	app := &Server{}
	app.SetTorHealth(true, true, "healthy", onionAddress, false)
	app.SetI2PHealth(true, true, "running", i2pAddress, "sam", false)

	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "I2P over HTTP", url: "http://" + i2pAddress + "/", want: false},
		{name: "I2P over HTTPS", url: "https://" + i2pAddress + "/", want: false},
		{name: "Tor overlay", url: "http://" + onionAddress + "/", want: true},
		{name: "public HTTPS", url: "https://dict.example.test/", want: true},
		{name: "public HTTP", url: "http://dict.example.test/", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", test.url, nil)
			if got := app.ownerCookieSecure(request); got != test.want {
				t.Fatalf("ownerCookieSecure() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestOwnerCookieMaxAgeUsesSharedDurationUnits(t *testing.T) {
	tests := []struct {
		value string
		want  int
		valid bool
	}{
		{value: "1", want: 24 * 60 * 60, valid: true},
		{value: "2mo", want: 60 * 24 * 60 * 60, valid: true},
		{value: "1Y", want: 365 * 24 * 60 * 60, valid: true},
		{value: "21y", valid: false},
		{value: "0d", valid: false},
		{value: "2ms", valid: false},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got, valid := ownerCookieMaxAgeSeconds(test.value)
			if valid != test.valid || valid && got != test.want {
				t.Fatalf("ownerCookieMaxAgeSeconds(%q) = %d, %t; want %d, %t", test.value, got, valid, test.want, test.valid)
			}
		})
	}
}
