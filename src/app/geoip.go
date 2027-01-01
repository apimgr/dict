package app

import (
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/server"
)

func geoIPPolicySettings(settings config.Values) server.GeoIPPolicySettings {
	return server.GeoIPPolicySettings{
		AllowCountries:  settings.Strings("geoip.allow_countries", nil),
		DenyCountries:   settings.Strings("geoip.deny_countries", nil),
		UnknownBehavior: settings.String("geoip.unknown", "allow"),
		TorBehavior:     settings.String("geoip.tor", "allow"),
	}
}
