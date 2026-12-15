package ipgeo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
)

func TestGeoFix_HKTWMOVariantsInIp2Region(t *testing.T) {
	cases := []struct {
		raw      string
		wantCode string
	}{
		{"中国|香港特别行政区|0|电讯盈科|CN", "HK"},
		{"中国|台湾省|台北市|中华电信|CN", "TW"},
		{"中国|澳门特别行政区|0|澳门电讯|CN", "MO"},
		{"中国|0|香港特别行政区|0|电讯盈科", "HK"},
		{"中国|0|台湾省|台北市|中华电信", "TW"},
		{"中国|0|澳门特别行政区|0|澳门电讯", "MO"},
		{"China|Hong Kong SAR|0|PCCW|CN", "HK"},
		{"China|Taiwan, Province of China|Taipei|CHT|CN", "TW"},
		{"China|Macau SAR|0|CTM|CN", "MO"},
		{"中国|广东省|深圳市|电信|CN", "CN"},
	}
	for _, tc := range cases {
		_, _, _, _, cc := ParseRegionStringWithCode(tc.raw)
		if cc != tc.wantCode {
			t.Fatalf("ParseRegionStringWithCode(%q) code = %q, want %q", tc.raw, cc, tc.wantCode)
		}
	}

	// 验证按 CN 提取国家段时不会误包含港澳台段
	dir := t.TempDir()
	v4 := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("1.1.1.0"), netip.MustParseAddr("1.1.1.255"), "中国|广东省|深圳市|电信|CN"},
		{netip.MustParseAddr("1.1.2.0"), netip.MustParseAddr("1.1.2.255"), "中国|香港特别行政区|0|电讯盈科|CN"},
		{netip.MustParseAddr("1.1.3.0"), netip.MustParseAddr("1.1.3.255"), "中国|台湾省|台北市|中华电信|CN"},
		{netip.MustParseAddr("1.1.4.0"), netip.MustParseAddr("1.1.4.255"), "中国|澳门特别行政区|0|澳门电讯|CN"},
	}, false)
	if err := os.WriteFile(filepath.Join(dir, "ip2region_v4.xdb"), v4, 0o600); err != nil {
		t.Fatalf("write xdb: %v", err)
	}
	svc := Open(dir, "", slog.Default())
	defer svc.Close()

	cnV4, _, err := svc.ExtractCountryRanges([]string{"CN"})
	if err != nil {
		t.Fatalf("ExtractCountryRanges(CN): %v", err)
	}
	if len(cnV4) != 1 || cnV4[0][0] != ip4ToUint32(netip.MustParseAddr("1.1.1.0")) {
		t.Fatalf("CN ranges = %+v, must exclude HK/TW/MO", cnV4)
	}
	hkV4, _, err := svc.ExtractCountryRanges([]string{"HK"})
	if err != nil || len(hkV4) != 1 || hkV4[0][0] != ip4ToUint32(netip.MustParseAddr("1.1.2.0")) {
		t.Fatalf("HK ranges = %+v err=%v", hkV4, err)
	}
}

func TestGeoFix_DBIPPriorityConflictMatchFallbackAndV6(t *testing.T) {
	dir := t.TempDir()

	// ip2region v4：
	// - 46.101.96.0/24 误标为美国/圣何塞（与 DB-IP DE 冲突）
	// - 114.114.114.0/24 标为中国/江苏省/南京市（与 DB-IP CN 一致）
	// - 103.10.1.0/24 标为中国|香港特别行政区|0|电讯盈科|CN（与 DB-IP HK 一致）
	// - 103.10.2.0/24 标为中国|台湾省|台北市|中华电信|CN（与 DB-IP TW 一致）
	// - 103.10.3.0/24 标为日本|东京都|东京|IIJ|JP（DB-IP 未覆盖，回退 ip2region）
	v4 := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("46.101.96.0"), netip.MustParseAddr("46.101.96.255"), "美国|加利福尼亚|圣何塞|DigitalOcean|US"},
		{netip.MustParseAddr("103.10.1.0"), netip.MustParseAddr("103.10.1.255"), "中国|香港特别行政区|0|电讯盈科|CN"},
		{netip.MustParseAddr("103.10.2.0"), netip.MustParseAddr("103.10.2.255"), "中国|台湾省|台北市|中华电信|CN"},
		{netip.MustParseAddr("103.10.3.0"), netip.MustParseAddr("103.10.3.255"), "日本|东京都|东京|IIJ|JP"},
		{netip.MustParseAddr("114.114.114.0"), netip.MustParseAddr("114.114.114.255"), "中国|江苏省|南京市|114DNS|CN"},
	}, false)
	v6 := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("2606:4700::"), netip.MustParseAddr("2606:4700::ffff"), "美国|加利福尼亚|旧金山|Cloudflare|US"},
		{netip.MustParseAddr("2400:3200::"), netip.MustParseAddr("2400:3200::ffff"), "中国|浙江省|杭州市|阿里云|CN"},
		{netip.MustParseAddr("2404:6800::"), netip.MustParseAddr("2404:6800::ffff"), "日本|东京都|东京|Google|JP"},
	}, true)

	countryV4 := strings.Join([]string{
		"46.101.96.0,46.101.96.127,DE",
		"46.101.96.128,46.101.96.255,DE", // 相邻同国，验证合并
		"103.10.1.0,103.10.1.255,HK",
		"103.10.2.0,103.10.2.255,TW",
		"114.114.114.0,114.114.114.255,CN",
	}, "\n") + "\n"
	countryV6 := strings.Join([]string{
		"2606:4700::,2606:4700::7fff,DE",
		"2606:4700::8000,2606:4700::ffff,DE", // 相邻同国 v6 合并
		"2400:3200::,2400:3200::ffff,CN",
	}, "\n") + "\n"
	asnV4 := "46.101.96.0,46.101.96.255,14061,DigitalOcean LLC\n"

	writeFile := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	writeFile("ip2region_v4.xdb", v4)
	writeFile("ip2region_v6.xdb", v6)
	writeFile("dbip-country-ipv4.csv", []byte(countryV4))
	writeFile("dbip-country-ipv6.csv", []byte(countryV6))
	writeFile("dbip-asn-ipv4.csv", []byte(asnV4))

	svc := Open(dir, "", slog.Default())
	defer svc.Close()

	res, err := svc.LookupBatch([]string{
		"46.101.96.10",
		"114.114.114.114",
		"103.10.1.5",
		"103.10.2.5",
		"103.10.3.5",
		"2606:4700::1",
		"2400:3200::1",
		"2404:6800::1",
	})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}

	// 1. 冲突：取 DB-IP DE + 德国，丢弃圣何塞/ISP，保留 ASN
	rDE := res["46.101.96.10"]
	if rDE.CountryCode != "DE" || rDE.Country != "德国" || rDE.Region != "" || rDE.City != "" || rDE.ISP != "" || rDE.ASN != 14061 {
		t.Fatalf("conflict DE result = %+v", rDE)
	}
	// 2. 一致（CN）：保留省市运营商
	rCN := res["114.114.114.114"]
	if rCN.CountryCode != "CN" || rCN.Country != "中国大陆" || rCN.Region != "江苏省" || rCN.City != "南京市" || rCN.ISP != "114DNS" {
		t.Fatalf("match CN result = %+v", rCN)
	}
	// 3. 港澳台一致：HK 名称「中国香港」、去掉冗余「香港特别行政区」、保留 ISP；TW 保留台北市与 ISP
	rHK := res["103.10.1.5"]
	if rHK.CountryCode != "HK" || rHK.Country != "中国香港" || rHK.Region != "" || rHK.ISP != "电讯盈科" {
		t.Fatalf("match HK result = %+v", rHK)
	}
	rTW := res["103.10.2.5"]
	if rTW.CountryCode != "TW" || rTW.Country != "中国台湾" || rTW.Region != "" || rTW.City != "台北市" || rTW.ISP != "中华电信" {
		t.Fatalf("match TW result = %+v", rTW)
	}
	// 4. DB-IP 未命中回退 ip2region
	rJP := res["103.10.3.5"]
	if rJP.CountryCode != "JP" || rJP.Country != "日本" || rJP.Region != "东京都" || rJP.City != "东京" || rJP.ISP != "IIJ" {
		t.Fatalf("fallback JP result = %+v", rJP)
	}
	// 5. IPv6 冲突 / 一致 / 回退
	rV6DE := res["2606:4700::1"]
	if rV6DE.CountryCode != "DE" || rV6DE.Country != "德国" || rV6DE.Region != "" || rV6DE.City != "" || rV6DE.ISP != "" {
		t.Fatalf("v6 conflict DE result = %+v", rV6DE)
	}
	rV6CN := res["2400:3200::1"]
	if rV6CN.CountryCode != "CN" || rV6CN.Country != "中国大陆" || rV6CN.Region != "浙江省" || rV6CN.City != "杭州市" {
		t.Fatalf("v6 match CN result = %+v", rV6CN)
	}
	rV6JP := res["2404:6800::1"]
	if rV6JP.CountryCode != "JP" || rV6JP.Country != "日本" || rV6JP.Region != "东京都" {
		t.Fatalf("v6 fallback JP result = %+v", rV6JP)
	}

	// 6. ExtractCountryRanges 与逐 IP 查询 100% 一致
	sampleIPs := []string{
		"46.101.96.0", "46.101.96.127", "46.101.96.128", "46.101.96.255",
		"103.10.1.0", "103.10.1.5", "103.10.2.5", "103.10.3.5", "114.114.114.114",
		"2606:4700::", "2606:4700::8000", "2400:3200::1", "2404:6800::1",
	}
	for _, cc := range []string{"US", "DE", "CN", "HK", "TW", "JP"} {
		ev4, ev6, err := svc.ExtractCountryRanges([]string{cc})
		if err != nil {
			t.Fatalf("ExtractCountryRanges(%s): %v", cc, err)
		}
		for _, ipStr := range sampleIPs {
			ip := netip.MustParseAddr(ipStr)
			inRanges := false
			if ip.Is4() {
				v := ip4ToUint32(ip)
				for _, r := range ev4 {
					if v >= r[0] && v <= r[1] {
						inRanges = true
						break
					}
				}
			} else {
				a := ip.As16()
				for _, r := range ev6 {
					if bytes.Compare(a[:], r[0][:]) >= 0 && bytes.Compare(a[:], r[1][:]) <= 0 {
						inRanges = true
						break
					}
				}
			}
			gotRes, _ := svc.LookupBatch([]string{ipStr})
			wantIn := gotRes[ipStr].CountryCode == cc
			if inRanges != wantIn {
				t.Fatalf("ExtractCountryRanges(%s) vs LookupBatch mismatch for %s: inRanges=%v lookupCC=%q",
					cc, ipStr, inRanges, gotRes[ipStr].CountryCode)
			}
		}
	}
}

func TestGeoFix_LegacyDownloadedDirSupplementsBundledCountryAndRollback(t *testing.T) {
	bundledDir := t.TempDir()
	dataDir := t.TempDir()

	v4XDB := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("46.101.96.0"), netip.MustParseAddr("46.101.96.255"), "美国|加利福尼亚|圣何塞|DO|US"},
		{netip.MustParseAddr("114.114.114.0"), netip.MustParseAddr("114.114.114.255"), "中国|江苏省|南京市|114DNS|CN"},
	}, false)
	bundledCountry := []byte("46.101.96.0,46.101.96.255,DE\n8.8.8.8,8.8.8.8,US\n")
	asnCSV := []byte("8.8.8.8,8.8.8.8,15169,Google LLC\n")

	// 写入镜像内置目录（含 dbip-country）
	if err := os.WriteFile(filepath.Join(bundledDir, "ip2region_v4.xdb"), v4XDB, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundledDir, "dbip-country-ipv4.csv"), bundledCountry, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundledDir, "dbip-asn-ipv4.csv"), asnCSV, 0o600); err != nil {
		t.Fatal(err)
	}

	// 构造旧版 dataDir/ipgeo/v-legacy/（只有 ip2region 与 dbip-asn，没有 dbip-country）
	legacyVer := "2026-11-legacy"
	legacyDir := filepath.Join(dataDir, "ipgeo", legacyVer)
	if err := os.MkdirAll(legacyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeGz := func(path string, raw []byte) string {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(raw)
		_ = zw.Close()
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	hashes := map[string]string{
		"ip2region_v4.xdb":  writeGz(filepath.Join(legacyDir, "ip2region_v4.xdb.gz"), v4XDB),
		"dbip-asn-ipv4.csv": writeGz(filepath.Join(legacyDir, "dbip-asn-ipv4.csv.gz"), asnCSV),
	}
	metaBytes, _ := json.Marshal(versionMeta{
		Version:       legacyVer,
		IP2RegionVer:  "2026-11-20",
		IP2RegionDate: "2026-11-20",
		ASNVer:        "2026-11",
		ASNDate:       "2026-11-01",
		Hashes:        hashes,
	})
	if err := os.WriteFile(filepath.Join(legacyDir, "metadata.json"), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	ptrBytes, _ := json.Marshal(activePointer{Current: legacyVer})
	if err := os.WriteFile(filepath.Join(dataDir, "ipgeo", "active.json"), ptrBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 新版本 bundle（46.101.96.0/24 改为 NL）
	newCountry := []byte("46.101.96.0,46.101.96.255,NL\n8.8.8.8,8.8.8.8,US\n")
	svc := Open(bundledDir, dataDir, slog.Default(), WithUpstreamFetcher(func(_ context.Context) (*downloadedBundle, error) {
		return &downloadedBundle{
			Version:       "2026-12-new",
			IP2RegionVer:  "2026-12-01",
			IP2RegionDate: "2026-12-01",
			CountryVer:    "2026-12",
			CountryDate:   "2026-12-01",
			ASNVer:        "2026-12",
			ASNDate:       "2026-12-01",
			Files: map[string][]byte{
				"ip2region_v4.xdb":      v4XDB,
				"dbip-country-ipv4.csv": newCountry,
				"dbip-asn-ipv4.csv":     asnCSV,
			},
		}, nil
	}))
	defer svc.Close()

	// 1. 启动加载旧版下载目录：自动从 bundledDir 补齐 dbip-country，立刻返回 DE（而非旧 ip2region 的 US）
	res1, err := svc.LookupBatch([]string{"46.101.96.10"})
	if err != nil {
		t.Fatalf("LookupBatch legacy: %v", err)
	}
	if res1["46.101.96.10"].CountryCode != "DE" {
		t.Fatalf("expected DE supplemented from bundled dir, got %+v", res1["46.101.96.10"])
	}
	info1 := svc.Info()
	srcOrigin := make(map[string]string)
	for _, s := range info1.Sources {
		srcOrigin[s.Key] = s.Origin
	}
	if srcOrigin["dbip_country"] != "bundled" || srcOrigin["ip2region"] != "downloaded" || srcOrigin["dbip_asn"] != "downloaded" {
		t.Fatalf("unexpected source origins for supplemented legacy dir: %+v", srcOrigin)
	}

	// 2. 在线更新：LRU 缓存被清空，立即返回新版本 NL
	if _, err := svc.Update(context.Background()); err != nil {
		t.Fatalf("Update: %v", err)
	}
	res2, err := svc.LookupBatch([]string{"46.101.96.10"})
	if err != nil {
		t.Fatalf("LookupBatch after update: %v", err)
	}
	if res2["46.101.96.10"].CountryCode != "NL" {
		t.Fatalf("expected NL after update (cache cleared), got %+v", res2["46.101.96.10"])
	}

	// 3. 回滚到旧版目录：同样补齐 bundled dbip-country，返回 DE 且缓存已清空
	if _, err := svc.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	res3, err := svc.LookupBatch([]string{"46.101.96.10"})
	if err != nil {
		t.Fatalf("LookupBatch after rollback: %v", err)
	}
	if res3["46.101.96.10"].CountryCode != "DE" {
		t.Fatalf("expected DE after rollback to legacy dir, got %+v", res3["46.101.96.10"])
	}
}

func readVmRSSKiB() int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				return v
			}
		}
	}
	return -1
}

// TestGeoFix_RealDatasetAccuracyAndMemory 使用真实数据文件验证：
// 1. countryTable 常驻内存增量 <= 15 MiB；
// 2. 公开云厂商网段样本（DigitalOcean / Vultr / GCP，覆盖 US/DE/NL/GB/SG/JP/HK/TW/IN）国家准确率 >= 97%。
// 未设置 ZPROXY_REAL_IPGEO_DIR 时自动跳过。
func TestGeoFix_RealDatasetAccuracyAndMemory(t *testing.T) {
	realDir := strings.TrimSpace(os.Getenv("ZPROXY_REAL_IPGEO_DIR"))
	if realDir == "" {
		t.Skip("ZPROXY_REAL_IPGEO_DIR not set; skipping real dataset accuracy & memory check")
	}
	if _, err := os.Stat(filepath.Join(realDir, "dbip-country-ipv4.csv.gz")); err != nil {
		t.Skipf("real dbip-country-ipv4.csv.gz not found in %s: %v", realDir, err)
	}

	// 1. 测量 countryTable 加载前后内存占用
	runtime.GC()
	debug.FreeOSMemory()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	rssBefore := readVmRSSKiB()

	cTbl, _, errs := loadCountryFromDir(realDir, nil, false)
	if len(errs) > 0 || cTbl == nil || !cTbl.HasData() {
		t.Fatalf("loadCountryFromDir(%s): tbl=%v errs=%v", realDir, cTbl, errs)
	}

	runtime.GC()
	debug.FreeOSMemory()
	runtime.ReadMemStats(&mAfter)
	rssAfter := readVmRSSKiB()

	heapDeltaBytes := int64(mAfter.HeapAlloc) - int64(mBefore.HeapAlloc)
	heapDeltaMiB := float64(heapDeltaBytes) / (1024 * 1024)
	rssDeltaMiB := float64(rssAfter-rssBefore) / 1024.0
	t.Logf("countryTable loaded: v4_entries=%d v6_entries=%d codes=%d HeapAlloc_delta=%.2fMiB VmRSS_before=%.2fMiB VmRSS_after=%.2fMiB VmRSS_delta=%.2fMiB",
		len(cTbl.v4First), len(cTbl.v6First), len(cTbl.codes)-1,
		heapDeltaMiB, float64(rssBefore)/1024.0, float64(rssAfter)/1024.0, rssDeltaMiB)
	if heapDeltaMiB > 15.0 {
		t.Fatalf("countryTable HeapAlloc delta %.2f MiB exceeds 15 MiB budget", heapDeltaMiB)
	}

	// 2. 用完整 Service 跑云厂商公开样本准确度回归
	svc := Open(realDir, "", slog.Default())
	defer svc.Close()

	f, err := os.Open(filepath.Join("testdata", "cloud_country_sample.csv"))
	if err != nil {
		t.Fatalf("open sample: %v", err)
	}
	defer f.Close()

	type sample struct {
		ip       string
		wantCC   string
		provider string
	}
	var samples []sample
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			continue
		}
		pfx, err := netip.ParsePrefix(strings.TrimSpace(parts[0]))
		if err != nil {
			t.Fatalf("parse sample prefix %q: %v", parts[0], err)
		}
		// 取网段内第一个主机地址（.1）
		ip := pfx.Masked().Addr().Next()
		samples = append(samples, sample{
			ip:       ip.String(),
			wantCC:   strings.ToUpper(strings.TrimSpace(parts[1])),
			provider: strings.TrimSpace(parts[2]),
		})
	}
	if len(samples) < 50 {
		t.Fatalf("expected >= 50 samples, got %d", len(samples))
	}

	ips := make([]string, len(samples))
	for i, s := range samples {
		ips[i] = s.ip
	}
	got, err := svc.LookupBatch(ips)
	if err != nil {
		t.Fatalf("LookupBatch real dataset: %v", err)
	}

	total := len(samples)
	matched := 0
	byProvider := make(map[string][2]int)
	for _, s := range samples {
		r := got[s.ip]
		st := byProvider[s.provider]
		st[1]++
		if r.CountryCode == s.wantCC {
			matched++
			st[0]++
		} else {
			t.Logf("mismatch: provider=%s ip=%s want=%s got=%s (%s)", s.provider, s.ip, s.wantCC, r.CountryCode, r.Country)
		}
		byProvider[s.provider] = st
	}
	acc := float64(matched) * 100.0 / float64(total)
	t.Logf("real dataset accuracy: %d/%d (%.2f%%)", matched, total, acc)
	for p, st := range byProvider {
		t.Logf("  %s: %d/%d (%.2f%%)", p, st[0], st[1], float64(st[0])*100.0/float64(st[1]))
	}
	if acc < 97.0 {
		t.Fatalf("country accuracy %.2f%% < 97.0%%", acc)
	}
	// 保持 cTbl 存活直到内存统计结束
	if cTbl.HasData() {
		runtime.KeepAlive(cTbl)
	}
}
