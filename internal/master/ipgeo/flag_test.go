package ipgeo

import "testing"

func TestCountryFlagEmojiAndParseRegionWithCode(t *testing.T) {
	if got := CountryFlagEmoji("JP"); got != "🇯🇵" {
		t.Fatalf("JP flag = %q, want 🇯🇵", got)
	}
	if got := CountryFlagEmoji("us"); got != "🇺🇸" {
		t.Fatalf("us flag = %q, want 🇺🇸", got)
	}
	if got := CountryFlagEmoji("invalid"); got != "" {
		t.Fatalf("invalid flag = %q, want empty", got)
	}

	_, _, _, _, cc := ParseRegionStringWithCode("日本|东京都|东京|ISP|JP")
	if cc != "JP" {
		t.Fatalf("expected JP from 5-part code, got %q", cc)
	}
	_, _, _, _, cc = ParseRegionStringWithCode("中国|0|香港|电讯盈科|0")
	if cc != "HK" {
		t.Fatalf("expected HK for 中国/香港, got %q", cc)
	}
	_, _, _, _, cc = ParseRegionStringWithCode("美国|加利福尼亚|洛杉矶|Cloudflare")
	if cc != "US" {
		t.Fatalf("expected US from Chinese name, got %q", cc)
	}
}
