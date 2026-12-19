package ipcontrol

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestBuildFromRangesMergeAndDecompose(t *testing.T) {
	// 1.2.3.0 - 1.2.3.127 + 1.2.3.128 - 1.2.3.255 -> 1.2.3.0/24
	// 10.0.0.0 - 10.0.0.255 (private) -> stripped
	v4 := [][2]uint32{
		{ip4ToUint32(netip.MustParseAddr("1.2.3.0")), ip4ToUint32(netip.MustParseAddr("1.2.3.127"))},
		{ip4ToUint32(netip.MustParseAddr("1.2.3.128")), ip4ToUint32(netip.MustParseAddr("1.2.3.255"))},
		{ip4ToUint32(netip.MustParseAddr("10.0.0.0")), ip4ToUint32(netip.MustParseAddr("10.0.0.255"))},
		{ip4ToUint32(netip.MustParseAddr("8.8.8.8")), ip4ToUint32(netip.MustParseAddr("8.8.8.8"))},
	}
	v6 := [][2][16]byte{
		{netip.MustParseAddr("2606:4700::").As16(), netip.MustParseAddr("2606:4700::ffff").As16()},
		{netip.MustParseAddr("fc00::").As16(), netip.MustParseAddr("fc00::ffff").As16()}, // ULA stripped
	}

	built, err := BuildFromRanges(v4, v6, MaxPrefixesPerList)
	if err != nil {
		t.Fatalf("BuildFromRanges failed: %v", err)
	}
	if len(built.V4Prefixes) != 2 {
		t.Fatalf("want 2 v4 prefixes, got %v", built.V4Prefixes)
	}
	if built.V4Prefixes[0].String() != "1.2.3.0/24" || built.V4Prefixes[1].String() != "8.8.8.8/32" {
		t.Fatalf("unexpected v4 prefixes: %v", built.V4Prefixes)
	}
	if len(built.V6Prefixes) != 1 || built.V6Prefixes[0].String() != "2606:4700::/112" {
		t.Fatalf("unexpected v6 prefixes: %v", built.V6Prefixes)
	}
	wantBody := "1.2.3.0/24\n8.8.8.8/32\n2606:4700::/112\n"
	if string(built.Body) != wantBody {
		t.Fatalf("unexpected body:\ngot:  %q\nwant: %q", string(built.Body), wantBody)
	}
	if !IsValidSHA256(built.SHA256) {
		t.Fatalf("invalid sha256: %q", built.SHA256)
	}

	compiled := ParseCompiledList(built.Body)
	if !compiled.Contains(netip.MustParseAddr("1.2.3.42")) {
		t.Fatalf("expected 1.2.3.42 to match")
	}
	if compiled.Contains(netip.MustParseAddr("10.0.0.1")) {
		t.Fatalf("expected private 10.0.0.1 not to match")
	}
	if !compiled.Contains(netip.MustParseAddr("2606:4700::1234")) {
		t.Fatalf("expected 2606:4700::1234 to match")
	}
	if compiled.Contains(netip.MustParseAddr("2606:4701::1")) {
		t.Fatalf("expected 2606:4701::1 not to match")
	}
}

func TestParseTextListAndFilters(t *testing.T) {
	input := `
# Spamhaus DROP style
; semicolon comment
1.10.16.0/20 ; SBL12345
1.19.0.0/16 # inline hash comment
8.8.8.8
45.33.32.1-45.33.32.4
# private and too-broad entries must be discarded
10.0.0.0/8
192.168.1.1
127.0.0.1
1.0.0.0/7
0.0.0.0/0
2000::/12
2606:4700:4700::/48 ; cloudflare
`
	v4, v6, err := ParseTextList(strings.NewReader(input), MaxFetchBytes)
	if err != nil {
		t.Fatalf("ParseTextList failed: %v", err)
	}
	built, err := BuildFromRanges(v4, v6, MaxPrefixesPerList)
	if err != nil {
		t.Fatalf("BuildFromRanges failed: %v", err)
	}
	compiled := CompileFromPrefixes(built.V4Prefixes, built.V6Prefixes)
	if !compiled.Contains(netip.MustParseAddr("1.10.16.5")) {
		t.Fatalf("expected 1.10.16.5 to match")
	}
	if !compiled.Contains(netip.MustParseAddr("45.33.32.3")) {
		t.Fatalf("expected 45.33.32.3 to match")
	}
	if !compiled.Contains(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatalf("expected 2606:4700:4700::1111 to match")
	}
	if compiled.Contains(netip.MustParseAddr("10.1.2.3")) {
		t.Fatalf("expected 10.1.2.3 to be filtered")
	}
	if compiled.Contains(netip.MustParseAddr("1.2.3.4")) {
		t.Fatalf("expected /7 broad prefix 1.0.0.0/7 to be filtered")
	}
	if compiled.Contains(netip.MustParseAddr("2001:4860::1")) {
		t.Fatalf("expected /12 broad prefix 2000::/12 to be filtered")
	}
}

func TestRedactURL(t *testing.T) {
	got := RedactURL("https://user:secret@example.com/list.txt?token=abc123#frag")
	want := "https://example.com/list.txt"
	if got != want {
		t.Fatalf("RedactURL got %q, want %q", got, want)
	}
}

func TestFetcherSSRFAndRedirects(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.2.3.0/24\n"))
	}))
	defer ts.Close()

	// Production fetcher must reject loopback httptest server
	f := DefaultFetcher()
	if _, err := f.Fetch(context.Background(), ts.URL+"?secret=1"); err == nil {
		t.Fatalf("expected SSRF block for loopback URL %s", ts.URL)
	} else if strings.Contains(err.Error(), "secret=1") {
		t.Fatalf("error leaked query string: %v", err)
	}

	// Non-http scheme rejected
	if _, err := f.Fetch(context.Background(), "file:///etc/passwd"); err == nil {
		t.Fatalf("expected file:// scheme to be rejected")
	}

	// Redirect limit (>3 hops) rejected even with AllowPrivateIPs=true
	var hops int
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops++
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer redirSrv.Close()

	tf := &Fetcher{AllowPrivateIPs: true, MaxRedirects: 3}
	if _, err := tf.Fetch(context.Background(), redirSrv.URL); err == nil {
		t.Fatalf("expected redirect limit error")
	}
}

func TestFileStoreWriteReadGC(t *testing.T) {
	dir := t.TempDir()
	fs := NewFileStore(dir)

	built1, err := BuildFromRanges([][2]uint32{{ip4ToUint32(netip.MustParseAddr("1.2.3.0")), ip4ToUint32(netip.MustParseAddr("1.2.3.255"))}}, nil, 100)
	if err != nil {
		t.Fatalf("build1: %v", err)
	}
	built2, err := BuildFromRanges([][2]uint32{{ip4ToUint32(netip.MustParseAddr("8.8.8.0")), ip4ToUint32(netip.MustParseAddr("8.8.8.255"))}}, nil, 100)
	if err != nil {
		t.Fatalf("build2: %v", err)
	}

	if _, err := fs.Write(built1.SHA256, built1.Body); err != nil {
		t.Fatalf("write1: %v", err)
	}
	if _, err := fs.Write(built2.SHA256, built2.Body); err != nil {
		t.Fatalf("write2: %v", err)
	}
	if !fs.Exists(built1.SHA256) || !fs.Exists(built2.SHA256) {
		t.Fatalf("expected both files to exist")
	}
	c, err := fs.LoadCompiled(built1.SHA256)
	if err != nil || !c.Contains(netip.MustParseAddr("1.2.3.9")) {
		t.Fatalf("LoadCompiled failed: %v", err)
	}

	removed := fs.GC(map[string]struct{}{built2.SHA256: {}})
	if removed != 1 {
		t.Fatalf("expected 1 file removed by GC, got %d", removed)
	}
	if fs.Exists(built1.SHA256) || !fs.Exists(built2.SHA256) {
		t.Fatalf("GC state mismatch")
	}
}

func TestFileStoreCorruptionDetectAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	fs := NewFileStore(dir)

	built, err := BuildFromRanges([][2]uint32{{ip4ToUint32(netip.MustParseAddr("1.2.3.0")), ip4ToUint32(netip.MustParseAddr("1.2.3.255"))}}, nil, 100)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	written, err := fs.Write(built.SHA256, built.Body)
	if err != nil || !written {
		t.Fatalf("initial write: written=%v err=%v", written, err)
	}
	// 再次写入同内容应跳过
	written, err = fs.Write(built.SHA256, built.Body)
	if err != nil || written {
		t.Fatalf("second write should skip: written=%v err=%v", written, err)
	}

	// 同字节长度覆盖损坏文件
	corrupt := bytes.Repeat([]byte("X"), len(built.Body))
	path, _ := fs.filePath(built.SHA256)
	if err := os.WriteFile(path, corrupt, 0o644); err != nil {
		t.Fatalf("corrupt file: %v", err)
	}
	if _, err := fs.ReadVerified(built.SHA256); !errors.Is(err, ErrCorruptedFile) {
		t.Fatalf("expected ErrCorruptedFile, got %v", err)
	}
	// Write 必须校验哈希并覆盖修复
	written, err = fs.Write(built.SHA256, built.Body)
	if err != nil || !written {
		t.Fatalf("repair write should overwrite: written=%v err=%v", written, err)
	}
	got, err := fs.ReadVerified(built.SHA256)
	if err != nil || string(got) != string(built.Body) {
		t.Fatalf("ReadVerified after repair failed: err=%v got=%q", err, string(got))
	}
}

func TestSSRFEmbeddedIPv6Private(t *testing.T) {
	blocked := []string{
		"64:ff9b::127.0.0.1",
		"64:ff9b::10.0.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::1",
		"2002:7f00:0001::1", // 6to4 127.0.0.1
		"2002:0a00:0001::1", // 6to4 10.0.0.1
		"2002:c0a8:0101::1", // 6to4 192.168.1.1
		"::127.0.0.1",       // ::/96 IPv4-compatible
		"::10.0.0.1",        // ::/96 IPv4-compatible
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if !isBlockedFetchIP(ip) {
			t.Errorf("expected %s to be blocked for SSRF", s)
		}
	}
	allowed := []string{
		"2606:4700:4700::1111",
		"64:ff9b::1.1.1.1",
		"2002:0101:0101::1", // 6to4 1.1.1.1
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if isBlockedFetchIP(ip) {
			t.Errorf("expected public IPv6 %s to be allowed", s)
		}
	}
}

func TestBM03_LoadCompiledVerifiesSHA256(t *testing.T) {
	dir := t.TempDir()
	fs := NewFileStore(dir)

	built, err := BuildFromRanges([][2]uint32{{ip4ToUint32(netip.MustParseAddr("1.2.3.0")), ip4ToUint32(netip.MustParseAddr("1.2.3.255"))}}, nil, 100)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if _, err := fs.Write(built.SHA256, built.Body); err != nil {
		t.Fatalf("write: %v", err)
	}
	// 篡改磁盘文件（绕过缓存）
	path, _ := fs.filePath(built.SHA256)
	if err := os.WriteFile(path, []byte("corrupted-content\n"), 0o644); err != nil {
		t.Fatalf("corrupt: %v", err)
	}
	if _, err := fs.LoadCompiled(built.SHA256); !errors.Is(err, ErrCorruptedFile) {
		t.Fatalf("LoadCompiled should reject corrupted file with ErrCorruptedFile, got %v", err)
	}
}

func TestBL01_IPv4MappedIPv6PrefixNoPanic(t *testing.T) {
	p := netip.MustParsePrefix("::ffff:1.2.3.0/120")
	c1 := CompileFromPrefixes([]netip.Prefix{p}, nil)
	if !c1.Contains(netip.MustParseAddr("1.2.3.42")) {
		t.Fatal("CompileFromPrefixes should match IPv4 inside ::ffff:1.2.3.0/120")
	}
	if c1.Contains(netip.MustParseAddr("1.2.4.1")) {
		t.Fatal("CompileFromPrefixes should not match outside prefix")
	}

	c2 := ParseCompiledList([]byte("::ffff:1.2.3.0/120\n"))
	if !c2.Contains(netip.MustParseAddr("1.2.3.99")) {
		t.Fatal("ParseCompiledList should match IPv4 inside ::ffff:1.2.3.0/120")
	}
}
