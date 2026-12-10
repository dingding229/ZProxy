package geodata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestCacheRejectsInvalidSHA256AndCrossOriginAndDoesNotLockOnEmptyURL(t *testing.T) {
	payload := []byte("fake-geodata-content")
	sum := sha256.Sum256(payload)
	validSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := NewCache(dir, srv.URL, srv.Client(), nil)
	ctx := context.Background()

	// 1. 路径穿越 SHA256 必须被拒绝
	if p, ready := c.ResolvePath(ctx, "geoip", &wire.GeoFile{
		SHA256: "../../escape",
		URL:    "/dl/geodata/geoip.dat",
	}, nil); ready || p != "" {
		t.Fatalf("expected invalid sha256 rejected, got path=%q ready=%v", p, ready)
	}

	// 2. 空 URL 不得永久锁死 downloading[key]
	if _, ready := c.ResolvePath(ctx, "geoip", &wire.GeoFile{
		SHA256: validSHA,
		URL:    "",
	}, nil); ready {
		t.Fatalf("expected not ready for empty URL")
	}

	// 3. 跨源 URL 必须被拒绝，不能写入目标文件
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer otherSrv.Close()
	if err := c.download(ctx, "geoip", &wire.GeoFile{
		SHA256: validSHA,
		URL:    otherSrv.URL + "/geoip.dat",
	}, filepath.Join(dir, "geodata", "geoip-"+validSHA+".dat")); err == nil {
		t.Fatalf("expected cross-origin download to fail")
	}

	// 4. 补全合法同源 URL 后应能正常下载并触发 onReady（证明步骤 2 未永久锁死）
	readyCh := make(chan struct{}, 1)
	_, ready := c.ResolvePath(ctx, "geoip", &wire.GeoFile{
		SHA256: validSHA,
		URL:    "/dl/geodata/geoip.dat",
	}, func() {
		select {
		case readyCh <- struct{}{}:
		default:
		}
	})
	if ready {
		t.Fatalf("expected async download on first valid call")
	}
	select {
	case <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for geodata download after empty-URL attempt")
	}
	target := filepath.Join(dir, "geodata", "geoip-"+validSHA+".dat")
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("expected downloaded geodata file %s: %v", target, err)
	}
}
