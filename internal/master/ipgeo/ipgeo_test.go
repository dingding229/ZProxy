package ipgeo

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type testXDBEntry struct {
	start  netip.Addr
	end    netip.Addr
	region string
}

// buildTestXDB 构造一个符合 ip2region xdb v2 (IPv4) / v3 (IPv6) 规范的内存镜像，用于单元测试。
func buildTestXDB(entries []testXDBEntry, isIPv6 bool) []byte {
	ipBytes := 4
	ver := uint16(2)
	if isIPv6 {
		ipBytes = 16
		ver = 3
	}
	segSize := ipBytes*2 + 6

	// 1. 数据区紧跟在 524544 字节（Header + VectorIndex）之后
	var dataBuf bytes.Buffer
	type segItem struct {
		start   netip.Addr
		end     netip.Addr
		dataLen uint16
		dataPtr uint32
	}
	segs := make([]segItem, 0, len(entries))
	for _, e := range entries {
		ptr := uint32(xdbMinBytes + dataBuf.Len())
		dataBuf.WriteString(e.region)
		segs = append(segs, segItem{
			start:   e.start.Unmap(),
			end:     e.end.Unmap(),
			dataLen: uint16(len(e.region)),
			dataPtr: ptr,
		})
	}

	startIndexPtr := uint32(xdbMinBytes + dataBuf.Len())
	endIndexPtr := startIndexPtr
	if len(segs) > 0 {
		endIndexPtr = startIndexPtr + uint32((len(segs)-1)*segSize)
	}

	totalLen := int(startIndexPtr) + len(segs)*segSize
	buf := make([]byte, totalLen)

	// Header
	binary.LittleEndian.PutUint16(buf[0:2], ver)
	binary.LittleEndian.PutUint16(buf[2:4], xdbPolicyVector)
	binary.LittleEndian.PutUint32(buf[8:12], startIndexPtr)
	binary.LittleEndian.PutUint32(buf[12:16], endIndexPtr)
	if isIPv6 {
		binary.LittleEndian.PutUint16(buf[16:18], 6)
		binary.LittleEndian.PutUint16(buf[18:20], 4)
	}

	// Data section
	copy(buf[xdbMinBytes:], dataBuf.Bytes())

	// Segment index & vector index
	for i, s := range segs {
		pos := int(startIndexPtr) + i*segSize
		var firstTwo [2]byte
		if !isIPv6 {
			a4s := s.start.As4()
			a4e := s.end.As4()
			firstTwo[0], firstTwo[1] = a4s[0], a4s[1]
			binary.LittleEndian.PutUint32(buf[pos:pos+4], binary.BigEndian.Uint32(a4s[:]))
			binary.LittleEndian.PutUint32(buf[pos+4:pos+8], binary.BigEndian.Uint32(a4e[:]))
		} else {
			a16s := s.start.As16()
			a16e := s.end.As16()
			firstTwo[0], firstTwo[1] = a16s[0], a16s[1]
			copy(buf[pos:pos+16], a16s[:])
			copy(buf[pos+16:pos+32], a16e[:])
		}
		binary.LittleEndian.PutUint16(buf[pos+ipBytes*2:pos+ipBytes*2+2], s.dataLen)
		binary.LittleEndian.PutUint32(buf[pos+ipBytes*2+2:pos+ipBytes*2+6], s.dataPtr)

		vOff := xdbHeaderLen + (int(firstTwo[0])*xdbVectorCols+int(firstTwo[1]))*xdbVectorIndexSize
		curLo := binary.LittleEndian.Uint32(buf[vOff : vOff+4])
		if curLo == 0 || uint32(pos) < curLo {
			binary.LittleEndian.PutUint32(buf[vOff:vOff+4], uint32(pos))
		}
		curHi := binary.LittleEndian.Uint32(buf[vOff+4 : vOff+8])
		if uint32(pos) > curHi {
			binary.LittleEndian.PutUint32(buf[vOff+4:vOff+8], uint32(pos))
		}
	}

	return buf
}

func TestXDBSearcherV4AndV6(t *testing.T) {
	v4Buf := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("1.1.1.0"), netip.MustParseAddr("1.1.1.255"), "澳大利亚|0|0|Cloudflare|AU"},
		{netip.MustParseAddr("8.8.8.0"), netip.MustParseAddr("8.8.8.255"), "美国|加利福尼亚|山景城|Google|US"},
		{netip.MustParseAddr("114.114.114.0"), netip.MustParseAddr("114.114.114.255"), "中国|江苏省|南京市|114DNS|CN"},
	}, false)

	s4, err := newXDBSearcher(v4Buf, false)
	if err != nil {
		t.Fatalf("newXDBSearcher v4: %v", err)
	}
	raw, ok := s4.Search(netip.MustParseAddr("8.8.8.8"))
	if !ok || raw != "美国|加利福尼亚|山景城|Google|US" {
		t.Fatalf("v4 search 8.8.8.8 got %q ok=%v", raw, ok)
	}
	c, r, city, isp := ParseRegionString(raw)
	if c != "美国" || r != "加利福尼亚" || city != "山景城" || isp != "Google" {
		t.Fatalf("ParseRegionString got %q/%q/%q/%q", c, r, city, isp)
	}
	if _, ok := s4.Search(netip.MustParseAddr("9.9.9.9")); ok {
		t.Fatalf("expected miss for 9.9.9.9")
	}

	v6Buf := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("2001:4860:4860::"), netip.MustParseAddr("2001:4860:4860::ffff"), "美国|加利福尼亚|山景城|Google|US"},
	}, true)
	s6, err := newXDBSearcher(v6Buf, true)
	if err != nil {
		t.Fatalf("newXDBSearcher v6: %v", err)
	}
	raw6, ok := s6.Search(netip.MustParseAddr("2001:4860:4860::8888"))
	if !ok || !strings.HasPrefix(raw6, "美国") {
		t.Fatalf("v6 search got %q ok=%v", raw6, ok)
	}

	// 畸形数据应拒绝
	if _, err := newXDBSearcher([]byte("too-short"), false); err == nil {
		t.Fatalf("expected error on truncated xdb")
	}
}

func TestASNRangeLookup(t *testing.T) {
	csvData := strings.Join([]string{
		"8.8.8.0,8.8.8.255,15169,Google LLC",
		"1.1.1.0,1.1.1.255,13335,Cloudflare Inc",
		"2001:4860:4860::,2001:4860:4860::ffff,15169,Google LLC",
		"192.0.2.0,192.0.2.255,0,Not routed",
	}, "\n")
	tbl, err := parseASNCSV(strings.NewReader(csvData))
	if err != nil {
		t.Fatalf("parseASNCSV: %v", err)
	}
	asn, org, ok := tbl.Search(netip.MustParseAddr("1.1.1.1"))
	if !ok || asn != 13335 || org != "Cloudflare Inc" {
		t.Fatalf("v4 ASN 1.1.1.1 got %d/%q ok=%v", asn, org, ok)
	}
	asn, org, ok = tbl.Search(netip.MustParseAddr("2001:4860:4860::8888"))
	if !ok || asn != 15169 || org != "Google LLC" {
		t.Fatalf("v6 ASN got %d/%q ok=%v", asn, org, ok)
	}
	if _, _, ok := tbl.Search(netip.MustParseAddr("9.9.9.9")); ok {
		t.Fatalf("expected ASN miss for 9.9.9.9")
	}
}

func TestIsPrivateIP(t *testing.T) {
	privates := []string{
		"127.0.0.1", "::1", "10.0.0.1", "172.16.5.1", "192.168.1.100",
		"100.64.0.1", "100.127.255.254", "169.254.1.1", "fd12:3456::1", "fe80::1",
	}
	for _, s := range privates {
		if !IsPrivateIP(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be private", s)
		}
	}
	publics := []string{"8.8.8.8", "1.1.1.1", "114.114.114.114", "2001:4860:4860::8888"}
	for _, s := range publics {
		if IsPrivateIP(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be public", s)
		}
	}
}

func TestLRUCacheEvictionAndTouch(t *testing.T) {
	c := newLRUCache(2)
	ip1 := netip.MustParseAddr("1.1.1.1")
	ip2 := netip.MustParseAddr("8.8.8.8")
	ip3 := netip.MustParseAddr("9.9.9.9")

	c.Put(ip1, LookupResult{Country: "AU"})
	c.Put(ip2, LookupResult{Country: "US"})
	// 访问 ip1 使其变为最近使用，随后插入 ip3 应淘汰 ip2
	if got, ok := c.Get(ip1); !ok || got.Country != "AU" {
		t.Fatalf("expected hit ip1")
	}
	c.Put(ip3, LookupResult{Country: "CH"})
	if _, ok := c.Get(ip2); ok {
		t.Fatalf("expected ip2 to be evicted")
	}
	if _, ok := c.Get(ip1); !ok {
		t.Fatalf("expected ip1 to remain")
	}
	c.Clear()
	if c.Len() != 0 {
		t.Fatalf("expected empty cache after Clear")
	}
}

func TestUpdateAtomicSwitchRollbackAndConcurrency(t *testing.T) {
	dataDir := t.TempDir()
	emptyBundled := t.TempDir()

	makeBundle := func(ver, city8888 string) *downloadedBundle {
		v4 := buildTestXDB([]testXDBEntry{
			{netip.MustParseAddr("8.8.8.0"), netip.MustParseAddr("8.8.8.255"), fmt.Sprintf("美国|加利福尼亚|%s|Google|US", city8888)},
			{netip.MustParseAddr("114.114.114.0"), netip.MustParseAddr("114.114.114.255"), "中国|江苏省|南京市|114DNS|CN"},
		}, false)
		v6 := buildTestXDB([]testXDBEntry{
			{netip.MustParseAddr("2001:4860:4860::"), netip.MustParseAddr("2001:4860:4860::ffff"), "美国|加利福尼亚|山景城|Google|US"},
		}, true)
		asnV4 := []byte("8.8.8.0,8.8.8.255,15169,Google LLC\n1.1.1.0,1.1.1.255,13335,Cloudflare Inc\n")
		return &downloadedBundle{
			Version:       ver,
			IP2RegionVer:  ver,
			IP2RegionDate: "2026-12-01",
			ASNVer:        "2026-12",
			ASNDate:       "2026-12-01",
			Files: map[string][]byte{
				"ip2region_v4.xdb":  v4,
				"ip2region_v6.xdb":  v6,
				"dbip-asn-ipv4.csv": asnV4,
			},
		}
	}

	var curBundle *downloadedBundle
	var bMu sync.Mutex
	svc := Open(emptyBundled, dataDir, slog.Default(), WithUpstreamFetcher(func(ctx context.Context) (*downloadedBundle, error) {
		bMu.Lock()
		defer bMu.Unlock()
		return curBundle, nil
	}))

	// 初始无数据 -> ErrUnavailable
	if _, err := svc.LookupBatch([]string{"8.8.8.8"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable initially, got %v", err)
	}

	// 更新到 v1
	curBundle = makeBundle("v1", "山景城")
	info1, err := svc.Update(context.Background())
	if err != nil || !info1.Available || info1.Version != "v1" {
		t.Fatalf("Update v1 failed: info=%+v err=%v", info1, err)
	}
	res1, err := svc.LookupBatch([]string{"8.8.8.8", "10.0.0.1", "not-an-ip"})
	if err != nil || res1["8.8.8.8"].City != "山景城" || res1["8.8.8.8"].ASN != 15169 || !res1["10.0.0.1"].Private || len(res1) != 2 {
		t.Fatalf("LookupBatch v1 unexpected: %+v err=%v", res1, err)
	}

	// 更新到 v2（并发查询同时进行，验证 -race 安全）
	var wg sync.WaitGroup
	stopCh := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopCh:
					return
				default:
					_, _ = svc.LookupBatch([]string{"8.8.8.8", "114.114.114.114", "100.64.0.5"})
				}
			}
		}()
	}

	bMu.Lock()
	curBundle = makeBundle("v2", "旧金山")
	bMu.Unlock()
	info2, err := svc.Update(context.Background())
	if err != nil || info2.Version != "v2" {
		close(stopCh)
		wg.Wait()
		t.Fatalf("Update v2 failed: info=%+v err=%v", info2, err)
	}
	close(stopCh)
	wg.Wait()

	res2, err := svc.LookupBatch([]string{"8.8.8.8"})
	if err != nil || res2["8.8.8.8"].City != "旧金山" {
		t.Fatalf("expected v2 city 旧金山, got %+v err=%v", res2, err)
	}

	// 损坏的更新包应被拒绝且不影响当前 v2
	bMu.Lock()
	curBundle = &downloadedBundle{Version: "v3-bad", Files: map[string][]byte{"ip2region_v4.xdb": []byte("corrupt")}}
	bMu.Unlock()
	if _, err := svc.Update(context.Background()); err == nil {
		t.Fatalf("expected corrupt update to fail")
	}
	resStillV2, _ := svc.LookupBatch([]string{"8.8.8.8"})
	if resStillV2["8.8.8.8"].City != "旧金山" {
		t.Fatalf("corrupt update broke active dataset: %+v", resStillV2)
	}

	// 回滚到 v1
	infoRB, err := svc.Rollback()
	if err != nil || infoRB.Version != "v1" {
		t.Fatalf("Rollback failed: info=%+v err=%v", infoRB, err)
	}
	resRB, err := svc.LookupBatch([]string{"8.8.8.8"})
	if err != nil || resRB["8.8.8.8"].City != "山景城" {
		t.Fatalf("after Rollback expected 山景城, got %+v err=%v", resRB, err)
	}
}

func TestBM01_ValidateBundleFallbackTempDir(t *testing.T) {
	v4 := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("114.114.114.0"), netip.MustParseAddr("114.114.114.255"), "中国|江苏省|南京市|114DNS|CN"},
	}, false)
	v6 := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("2001:4860:4860::"), netip.MustParseAddr("2001:4860:4860::ffff"), "美国|加利福尼亚|山景城|Google|US"},
	}, true)
	b := &downloadedBundle{
		Version:       "v-test",
		IP2RegionVer:  "v-test",
		IP2RegionDate: "2026-12-01",
		Files: map[string][]byte{
			"ip2region_v4.xdb": v4,
			"ip2region_v6.xdb": v6,
		},
	}

	// 模拟只读容器导致默认临时目录不可写：必须回退到 fallbackTempDir
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "nonexistent-readonly-tmp"))
	fallbackDir := t.TempDir()
	ds, hashes, err := validateBundle(b, fallbackDir)
	if err != nil {
		t.Fatalf("validateBundle should succeed via fallbackTempDir, got: %v", err)
	}
	defer ds.closeFiles()
	if len(hashes) != 2 || ds.v4 == nil || ds.v6 == nil {
		t.Fatalf("unexpected validated dataset: hashes=%d v4=%v v6=%v", len(hashes), ds.v4 != nil, ds.v6 != nil)
	}
}

func TestBM02_LazyLoadInitializesLRUCache(t *testing.T) {
	bundledDir := t.TempDir()
	dataDir := t.TempDir()
	v4 := buildTestXDB([]testXDBEntry{
		{netip.MustParseAddr("114.114.114.0"), netip.MustParseAddr("114.114.114.255"), "中国|江苏省|南京市|114DNS|CN"},
	}, false)
	if err := os.WriteFile(filepath.Join(bundledDir, "ip2region_v4.xdb"), v4, 0o644); err != nil {
		t.Fatal(err)
	}

	svc := Open(bundledDir, dataDir, slog.Default())
	defer svc.Close()

	res, err := svc.LookupBatch([]string{"114.114.114.114"})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	if res["114.114.114.114"].CountryCode != "CN" || res["114.114.114.114"].Country != "中国大陆" {
		t.Fatalf("unexpected lookup result: %+v", res["114.114.114.114"])
	}
	if got := svc.Info().CacheSize; got != 1 {
		t.Fatalf("expected CacheSize=1 after lazy-load lookup, got %d", got)
	}

	// 同步验证带 Zone ID 的保留 IPv6 地址被识别为私网/保留
	if !IsPrivateIP(netip.MustParseAddr("2001:db8::1%eth0")) {
		t.Fatal("expected zoned documentation IPv6 to be private/reserved")
	}
}
