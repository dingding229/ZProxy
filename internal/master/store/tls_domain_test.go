package store

import "testing"

func TestCertCoversDomainRFC6125(t *testing.T) {
	cases := []struct {
		name        string
		certDomains []string
		target      string
		want        bool
	}{
		{"exact match", []string{"example.net"}, "example.net", true},
		{"case insensitive and trailing dot", []string{"*.EXAMPLE.NET."}, "HK.example.net.", true},
		{"wildcard single-level subdomain", []string{"*.example.net"}, "hk.example.net", true},
		{"wildcard rejects multi-level subdomain", []string{"*.example.net"}, "a.b.example.net", false},
		{"wildcard rejects apex domain", []string{"*.example.net"}, "example.net", false},
		{"wildcard plus apex matches apex", []string{"*.example.net", "example.net"}, "example.net", true},
		{"wildcard rejects suffix trick", []string{"*.example.net"}, "evil-example.net", false},
		{"wildcard rejects TLD wildcard", []string{"*.com"}, "example.com", false},
		{"rejects IP literal", []string{"*.example.net", "1.2.3.4"}, "1.2.3.4", false},
		{"rejects wildcard as target", []string{"*.example.net"}, "*.example.net", false},
		{"rejects single label", []string{"localhost"}, "localhost", false},
		{"rejects empty target", []string{"*.example.net"}, "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CertCoversDomain(tc.certDomains, tc.target); got != tc.want {
				t.Fatalf("CertCoversDomain(%v, %q) = %v, want %v", tc.certDomains, tc.target, got, tc.want)
			}
		})
	}
}

func TestNormalizeAndValidateTLSDomain(t *testing.T) {
	got, err := NormalizeAndValidateTLSDomain("  HK-01.EXAMPLE.NET.  ")
	if err != nil || got != "hk-01.example.net" {
		t.Fatalf("got (%q, %v), want (hk-01.example.net, nil)", got, err)
	}
	if empty, err := NormalizeAndValidateTLSDomain("   "); err != nil || empty != "" {
		t.Fatalf("empty domain should be allowed, got (%q, %v)", empty, err)
	}
	for _, bad := range []string{"1.2.3.4", "::1", "*.example.net", "singlelabel", "-bad.example.com", "bad-.example.com", "bad space.com"} {
		if _, err := NormalizeAndValidateTLSDomain(bad); err == nil {
			t.Fatalf("expected error for invalid domain %q", bad)
		}
	}
}
