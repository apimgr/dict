package acme

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestImportTSIGFileFormats(t *testing.T) {
	tests := []struct {
		name string
		body string
		want map[string]string
	}{
		{
			name: "bind",
			body: `key "acme." { algorithm hmac-sha256.; secret "c2VjcmV0"; };`,
			want: map[string]string{
				"DNSUPDATE_TSIG_KEY": "acme.", "DNSUPDATE_TSIG_SECRET": "c2VjcmV0", "DNSUPDATE_TSIG_ALGORITHM": "hmac-sha256.",
			},
		},
		{
			name: "certbot",
			body: "dns_rfc2136_server = 2001:db8::53\ndns_rfc2136_name = acme.\ndns_rfc2136_secret = c2VjcmV0\ndns_rfc2136_algorithm = HMAC-SHA512\ndns_rfc2136_port = 5353\ndns_rfc2136_sign_query = True\n",
			want: map[string]string{
				"DNSUPDATE_TSIG_KEY": "acme.", "DNSUPDATE_TSIG_SECRET": "c2VjcmV0", "DNSUPDATE_TSIG_ALGORITHM": "hmac-sha512.", "DNSUPDATE_NAMESERVER": "[2001:db8::53]:5353",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.conf")
			if err := os.WriteFile(path, []byte(test.body), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := ImportTSIGFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("imported values = %#v, want %#v", got, test.want)
			}
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(contents) != test.body {
				t.Fatal("key file was modified")
			}
		})
	}
}

func TestImportTSIGFileRejectsUnsafeAndUnsupportedFiles(t *testing.T) {
	directory := t.TempDir()
	regular := filepath.Join(directory, "dns.conf")
	if err := os.WriteFile(regular, []byte("key \"acme.\" { algorithm hmac-md5.sig-alg.reg.int.; secret \"c2VjcmV0\"; };"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportTSIGFile(regular); err == nil {
		t.Fatal("MD5 algorithm was accepted")
	}
	link := filepath.Join(directory, "linked.conf")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportTSIGFile(link); err == nil {
		t.Fatal("symlinked key file was accepted")
	}
	certbot := filepath.Join(directory, "certbot.conf")
	if err := os.WriteFile(certbot, []byte("dns_rfc2136_server = dns.example\ndns_rfc2136_name = acme.\ndns_rfc2136_secret = c2VjcmV0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportTSIGFile(certbot); err == nil {
		t.Fatal("certbot file without an algorithm was accepted")
	}
}
