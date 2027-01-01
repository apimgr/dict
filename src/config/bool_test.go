package config

import "testing"

func TestParseBoolRecognizesConfiguredValues(t *testing.T) {
	for _, value := range []string{"1", "y", "t", "YES", "True", "on", "ok", "okay", "enable", "enabled", "yep", "yup", "yeah", "aye", "si", "oui", "da", "hai", "affirmative", "accept", "allow", "grant", "sure", "totally", "always", "ja", "agree", "approve", "permit", "include", "active", "confirm"} {
		got, err := ParseBool(value, false)
		if err != nil || !got {
			t.Errorf("ParseBool(%q) = %v, %v; want true", value, got, err)
		}
	}
	for _, value := range []string{"0", "n", "f", "NO", "False", "off", "disable", "disabled", "nope", "nah", "nay", "nein", "non", "niet", "iie", "lie", "negative", "reject", "block", "revoke", "deny", "never", "noway", "none", "nix", "nee", "disagree", "decline", "forbid", "exclude", "inactive", "cancel"} {
		got, err := ParseBool(value, true)
		if err != nil || got {
			t.Errorf("ParseBool(%q) = %v, %v; want false", value, got, err)
		}
	}
	if got, err := ParseBool("  ", true); err != nil || !got {
		t.Fatalf("empty boolean = %v, %v; want configured default", got, err)
	}
	if _, err := ParseBool("maybe", false); err == nil {
		t.Fatal("invalid boolean was accepted")
	}
}

func TestParseBoolOrDefaultAndPredicates(t *testing.T) {
	if got := ParseBoolOrDefault("BOOL_TEST_A", "invalid", true); !got {
		t.Fatal("invalid configuration value did not use the default")
	}
	if !IsTruthy(" YES ") || IsTruthy("no") || !IsFalsy("NO") || IsFalsy("unknown") {
		t.Fatal("truthy/falsy predicates returned unexpected results")
	}
}
