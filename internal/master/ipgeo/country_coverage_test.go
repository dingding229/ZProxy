package ipgeo

import (
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"testing"
)

func TestISO3166ChineseCatalogCompleteness(t *testing.T) {
	if len(countryCodeToName) < 249 {
		t.Fatalf("expected at least 249 ISO 3166-1 entries, got %d", len(countryCodeToName))
	}
	mustHave := map[string]string{
		"CN": "中国大陆",
		"HK": "中国香港",
		"MO": "中国澳门",
		"TW": "中国台湾",
		"AF": "阿富汗",
		"AL": "阿尔巴尼亚",
		"BD": "孟加拉国",
		"BY": "白俄罗斯",
		"JP": "日本",
		"KR": "韩国",
		"SG": "新加坡",
		"US": "美国",
	}
	for code, wantName := range mustHave {
		if got := CountryNameByCode(code); got != wantName {
			t.Errorf("CountryNameByCode(%q) = %q, want %q", code, got, wantName)
		}
		if gotCode := ResolveCountryCode(wantName, ""); gotCode != code {
			t.Errorf("ResolveCountryCode(%q) = %q, want %q", wantName, gotCode, code)
		}
	}
}

func TestRealXDBCountryCoverage(t *testing.T) {
	dir := os.Getenv("IPGEO_TEST_DIR")
	if dir == "" {
		t.Skip("set IPGEO_TEST_DIR to verify real xdb country coverage")
	}
	svc := Open(dir, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer svc.Close()

	svc.mu.RLock()
	d := svc.data
	svc.mu.RUnlock()
	if d == nil {
		t.Fatal("dataset not loaded")
	}

	unmapped := make(map[string]string)
	missingZh := make(map[string]string)
	mapped := make(map[string]struct{})
	check := func(region string) {
		country, _, _, _, code := ParseRegionStringWithCode(region)
		if country == "" || strings.EqualFold(country, "Reserved") {
			return
		}
		if code == "" {
			unmapped[country] = region
			return
		}
		mapped[code] = struct{}{}
		if CountryNameByCode(code) == "" {
			missingZh[code] = region
		}
	}
	if d.v4 != nil {
		if err := d.v4.IterateV4(func(_, _ uint32, region string) bool {
			check(region)
			return true
		}); err != nil {
			t.Fatalf("iterate v4: %v", err)
		}
	}
	if d.v6 != nil {
		if err := d.v6.IterateV6(func(_, _ [16]byte, region string) bool {
			check(region)
			return true
		}); err != nil {
			t.Fatalf("iterate v6: %v", err)
		}
	}

	t.Logf("xdb mapped=%d unmapped=%d missingZh=%d", len(mapped), len(unmapped), len(missingZh))
	if len(unmapped) > 0 {
		keys := make([]string, 0, len(unmapped))
		for k := range unmapped {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			t.Errorf("UNMAPPED country=%q sample=%q", k, unmapped[k])
		}
	}
	if len(missingZh) > 0 {
		keys := make([]string, 0, len(missingZh))
		for k := range missingZh {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			t.Errorf("MISSING_ZH code=%q sample=%q", k, missingZh[k])
		}
	}
}
