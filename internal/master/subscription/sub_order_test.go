package subscription

import (
	"encoding/base64"
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestApplyUserSubOrder_MixNewDeletedInfoAndRender(t *testing.T) {
	nodes := []Node{
		{
			Name: "HK", OrderKey: "zp:d:1", Protocol: wire.ProtoSocks5, Combo: ComboSocks5,
			Server: "198.51.100.1", Port: 1080, Username: "u", Password: "p", UDP: true,
		},
		{
			Name: "JP", OrderKey: "zp:r:2:10", Entry: EntryRelay, Protocol: wire.ProtoSnell, Combo: ComboSnellV4,
			Server: "198.51.100.2", Port: 9001, SnellPSK: "psk1", SnellVersion: 4, UDP: true,
		},
		{
			Name: "HK 2", Source: SourceExternal, OrderKey: "ext:5:aaaa", ExtSourceID: 5, ExtSourceName: "机场A",
			Protocol: wire.ProtoTrojan, Combo: ComboTrojanTCPTLS,
			Server: "198.51.100.3", Port: 443, Password: "tpw", Security: "tls", SNI: "t.example.com", UDP: true,
		},
		{
			Name: "US-New", Source: SourceExternal, OrderKey: "ext:5:bbbb", ExtSourceID: 5, ExtSourceName: "机场A",
			Protocol: wire.ProtoSocks5, Combo: ComboSocks5,
			Server: "198.51.100.4", Port: 1080, Username: "u2", Password: "p2", UDP: true,
		},
		{
			Name: "剩余流量: 100 GB", InfoOnly: true, Entry: EntryInfo, Protocol: ProtoInfo,
		},
	}

	// 1. 空排序图应原样返回
	unchanged := ApplyUserSubOrder(nodes, nil)
	if len(unchanged) != len(nodes) || unchanged[0].OrderKey != "zp:d:1" {
		t.Fatalf("empty order map should not alter slice")
	}

	// 2. 自定义混排：ext:5:aaaa("HK 2") -> zp:r:2:10("JP") -> zp:d:1("HK")；包含已删除键 "zp:d:999"；未记录的 "US-New" 追加末尾；信息节点保持在末尾
	orderMap := map[string]int{
		"ext:5:aaaa": 10,
		"zp:d:999":   15, // 已不存在的键，应忽略
		"zp:r:2:10":  20,
		"zp:d:1":     30,
	}
	reordered := ApplyUserSubOrder(nodes, orderMap)
	wantOrder := []string{"HK 2", "JP", "HK", "US-New", "剩余流量: 100 GB"}
	if len(reordered) != len(wantOrder) {
		t.Fatalf("len=%d, want %d", len(reordered), len(wantOrder))
	}
	for i, w := range wantOrder {
		if reordered[i].Name != w {
			t.Fatalf("reordered[%d].Name = %q, want %q (all=%+v)", i, reordered[i].Name, w, reordered)
		}
	}
	if !reordered[4].InfoOnly {
		t.Fatalf("expected InfoOnly node to stay at the end")
	}

	// 3. Clash 渲染：proxies、Proxy 组、Auto 组、外部节点组均严格遵守自定义顺序
	clashOut := Render(TargetClash, reordered).Content
	idxHK2 := strings.Index(clashOut, "name: HK 2")
	idxJP := strings.Index(clashOut, "name: JP")
	idxHK := strings.Index(clashOut, "name: HK\n")
	idxUS := strings.Index(clashOut, "name: US-New")
	if !(idxHK2 >= 0 && idxHK2 < idxJP && idxJP < idxHK && idxHK < idxUS) {
		t.Fatalf("Clash proxies order mismatch:\n%s", clashOut)
	}
	// 检查 Auto 组内顺序（HK 2 -> JP -> HK -> US-New）
	autoIdx := strings.Index(clashOut, "name: Auto")
	if autoIdx < 0 {
		t.Fatalf("Clash missing Auto group:\n%s", clashOut)
	}
	autoSection := clashOut[autoIdx:]
	if !(strings.Index(autoSection, "- HK 2") < strings.Index(autoSection, "- JP") &&
		strings.Index(autoSection, "- JP") < strings.Index(autoSection, "- HK\n") &&
		strings.Index(autoSection, "- HK\n") < strings.Index(autoSection, "- US-New")) {
		t.Fatalf("Clash Auto group order mismatch:\n%s", autoSection)
	}
	// 检查外部节点组顺序（HK 2 -> US-New）
	extGrpIdx := strings.Index(clashOut, "name: 外部节点")
	if extGrpIdx < 0 {
		t.Fatalf("Clash missing 外部节点 group:\n%s", clashOut)
	}
	extSection := clashOut[extGrpIdx:]
	if !(strings.Index(extSection, "- HK 2") < strings.Index(extSection, "- US-New")) {
		t.Fatalf("Clash 外部节点 group order mismatch:\n%s", extSection)
	}

	// 4. 能力过滤后相对顺序不变：URI 过滤掉 Snell(JP)，剩下顺序应为 HK 2 -> HK -> US-New
	uriRes := Render(TargetURI, reordered)
	rawURI, err := base64.StdEncoding.DecodeString(strings.TrimSpace(uriRes.Content))
	if err != nil {
		t.Fatalf("decode uri base64: %v", err)
	}
	uriStr := string(rawURI)
	if strings.Contains(uriStr, "198.51.100.2") {
		t.Fatalf("URI should filter out Snell JP:\n%s", uriStr)
	}
	u1 := strings.Index(uriStr, "198.51.100.3") // HK 2
	u2 := strings.Index(uriStr, "198.51.100.1") // HK
	u3 := strings.Index(uriStr, "198.51.100.4") // US-New
	if !(u1 >= 0 && u1 < u2 && u2 < u3) {
		t.Fatalf("URI filtered order mismatch (HK 2 -> HK -> US-New):\n%s", uriStr)
	}

	// 5. sing-box 输出顺序一致
	sbOut := Render(TargetSingBox, reordered).Content
	s1 := strings.Index(sbOut, `"HK 2"`)
	s2 := strings.Index(sbOut, `"JP"`)
	s3 := strings.Index(sbOut, `"HK"`)
	s4 := strings.Index(sbOut, `"US-New"`)
	if !(s1 >= 0 && s1 < s2 && s2 < s3 && s3 < s4) {
		t.Fatalf("sing-box order mismatch:\n%s", sbOut)
	}
}
