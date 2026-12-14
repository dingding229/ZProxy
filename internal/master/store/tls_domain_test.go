package store

import "testing"

func TestCertCoversDomainRFC6125(t *testing.T) {
	cases := []struct {
		name        string
		certDomains []string
		target      string
		want        bool
	}{
		{"exact match", []string{"194211.xyz"}, "194211.xyz", true},
		{"case insensitive and trailing dot", []string{"*.194211.XYZ."}, "HK.194211.xyz.", true},
		{"wildcard single-level subdomain", []string{"*.194211.xyz"}, "hk.194211.xyz", true},
		{"wildcard rejects multi-level subdomain", []string{"*.194211.xyz"}, "a.b.194211.xyz", false},
		{"wildcard rejects apex domain", []string{"*.194211.xyz"}, "194211.xyz", false},
		{"wildcard plus apex matches apex", []string{"*.194211.xyz", "194211.xyz"}, "194211.xyz", true},
		{"wildcard rejects suffix trick", []string{"*.194211.xyz"}, "evil-194211.xyz", false},
		{"wildcard rejects TLD wildcard", []string{"*.com"}, "example.com", false},
		{"rejects IP literal", []string{"*.194211.xyz", "1.2.3.4"}, "1.2.3.4", false},
		{"rejects wildcard as target", []string{"*.194211.xyz"}, "*.194211.xyz", false},
		{"rejects single label", []string{"localhost"}, "localhost", false},
		{"rejects empty target", []string{"*.194211.xyz"}, "", false},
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
	got, err := NormalizeAndValidateTLSDomain("  HK-01.194211.XYZ.  ")
	if err != nil || got != "hk-01.194211.xyz" {
		t.Fatalf("got (%q, %v), want (hk-01.194211.xyz, nil)", got, err)
	}
	if empty, err := NormalizeAndValidateTLSDomain("   "); err != nil || empty != "" {
		t.Fatalf("empty domain should be allowed, got (%q, %v)", empty, err)
	}
	for _, bad := range []string{"1.2.3.4", "::1", "*.194211.xyz", "singlelabel", "-bad.example.com", "bad-.example.com", "bad space.com"} {
		if _, err := NormalizeAndValidateTLSDomain(bad); err == nil {
			t.Fatalf("expected error for invalid domain %q", bad)
		}
	}
}
