package server

import (
	"strings"
	"testing"
)

func TestDiagfix2C1_RedactIPsMultiLevelEscapes(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		mustNot   []string
		mustMatch []string
	}{
		{
			name:      "single_escape_ipv4",
			raw:       `{"detail":"dial tcp -\u003e203.0.113.9:443 failed"}`,
			mustNot:   []string{"203.0.113.9"},
			mustMatch: []string{`-\u003e203.0.*.*:443`},
		},
		{
			name:      "double_escape_ipv4_nested_json",
			raw:       `{"detail":"\"dial tcp -\\u003e203.0.113.9:443 failed\""}`,
			mustNot:   []string{"203.0.113.9"},
			mustMatch: []string{`-\\u003e203.0.*.*:443`},
		},
		{
			name:      "quad_escape_ipv4",
			raw:       `{"detail":"-\\\\u003e198.51.100.42:8443"}`,
			mustNot:   []string{"198.51.100.42"},
			mustMatch: []string{`-\\\\u003e198.51.*.*:8443`},
		},
		{
			name:      "double_escape_ipv6_with_port",
			raw:       `{"detail":"connect -\\u003e[2001:db8:abcd::9]:443\\n2001:db8:1234::7"}`,
			mustNot:   []string{"2001:db8:abcd::9", "2001:db8:1234::7"},
			mustMatch: []string{`-\\u003e[2001:db8:`, `\\n2001:db8:`},
		},
		{
			name:      "escaped_quotes_and_newlines",
			raw:       `\\\"192.0.2.77\\\"\\n203.0.113.88`,
			mustNot:   []string{"192.0.2.77", "203.0.113.88"},
			mustMatch: []string{"192.0.*.*", "203.0.*.*"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactIPsInText(tc.raw)
			for _, bad := range tc.mustNot {
				if strings.Contains(got, bad) {
					t.Fatalf("redactIPsInText(%q) = %q, still contains %q", tc.raw, got, bad)
				}
			}
			for _, want := range tc.mustMatch {
				if !strings.Contains(got, want) {
					t.Fatalf("redactIPsInText(%q) = %q, missing %q", tc.raw, got, want)
				}
			}
		})
	}
}
