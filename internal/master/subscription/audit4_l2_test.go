package subscription

import (
	"strings"
	"testing"

	"zproxy/internal/wire"
)

// TestAudit4_L2_SurgeSanitizeAndNameDedup 验证 L2：
// 1. Snell/VLESS 拼接字段含逗号时不会注入新参数；
// 2. 清洗逗号/等号后重名的节点会自动二次去重。
func TestAudit4_L2_SurgeSanitizeAndNameDedup(t *testing.T) {
	nodes := []Node{
		{
			Name:         "HK,1",
			Protocol:     wire.ProtoSnell,
			Server:       "1.2.3.4",
			Port:         443,
			SnellVersion: 5,
			SnellPSK:     "psk1,skip-cert-verify=true",
			SnellObfs:    "http,obfs-host=evil.com",
		},
		{
			Name:         "HK 1",
			Protocol:     wire.ProtoSnell,
			Server:       "1.2.3.5",
			Port:         443,
			SnellVersion: 5,
			SnellPSK:     "psk2",
		},
	}

	out := renderSurge(nodes)
	if strings.Contains(out, ", skip-cert-verify=true") || strings.Contains(out, "obfs-host=evil.com") && strings.Contains(out, ", obfs-host=evil.com") {
		t.Fatalf("injected parameter found in Surge output:\n%s", out)
	}
	if !strings.Contains(out, "HK 1 =") || !strings.Contains(out, "HK 1 2 =") {
		t.Fatalf("expected post-sanitize name dedup (HK 1 and HK 1 2), got:\n%s", out)
	}
}
