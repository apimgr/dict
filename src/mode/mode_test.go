package mode

import "testing"

func TestParseModeAliases(t *testing.T) {
	for input, want := range map[string]Name{"prod": Production, "production": Production, "dev": Development, "devel": Development, "development": Development, "debug": Debug} {
		got, err := Parse(input)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
}

func TestResolvePrecedence(t *testing.T) {
	debugOff := false
	settings, err := Resolve("dev", "debug", "production", &debugOff, "true", true)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Mode != Development || settings.Debug {
		t.Fatalf("unexpected settings: %+v", settings)
	}
	settings, err = Resolve("", "debug", "production", nil, "false", true)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Mode != Debug || settings.Debug {
		t.Fatalf("unexpected env settings: %+v", settings)
	}
	settings, err = Resolve("", "", "production", nil, "affirmative", true)
	if err != nil {
		t.Fatal(err)
	}
	if !settings.Debug {
		t.Fatalf("truthy debug environment value was ignored: %+v", settings)
	}
}
