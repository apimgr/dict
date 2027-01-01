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
