//go:build !windows

package terminal

import "testing"

func TestSupportsUnicodeUsesFirstConfiguredLocaleEncoding(t *testing.T) {
	t.Setenv("LC_ALL", "C")
	t.Setenv("LC_CTYPE", "fr_FR.UTF8")
	t.Setenv("LANG", "en_US.UTF-8")
	if supportsUTF8Encoding() {
		t.Fatal("non-UTF-8 LC_ALL did not take precedence")
	}
	t.Setenv("LC_ALL", "")
	if !supportsUTF8Encoding() {
		t.Fatal("UTF8 LC_CTYPE was not accepted")
	}
	t.Setenv("LC_CTYPE", "")
	if !supportsUTF8Encoding() {
		t.Fatal("UTF-8 LANG was not accepted")
	}
	t.Setenv("LANG", "C")
	if supportsUTF8Encoding() {
		t.Fatal("locale without UTF-8 encoding was accepted")
	}
}
