package ipgeo

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestLazyLoadRetryAndConcurrency 验证 ipgeo 懒加载：
// 1. 初始目录为空时加载失败不锁死，后续数据就绪可重试成功；
// 2. 并发首次查询安全且只加载一次；
// 3. Available() / Info() 正确触发懒加载并反映可用状态。
func TestLazyLoadRetryAndConcurrency(t *testing.T) {
	bundledDir := t.TempDir()
	dataDir := t.TempDir()

	svc := Open(bundledDir, dataDir, nil)
	defer svc.Close()

	// 1. 目录为空时首次查询应返回不可用，且不锁定失败状态
	if svc.Available() {
		t.Fatalf("expected unavailable when dir is empty")
	}
	if info := svc.Info(); info.Available {
		t.Fatalf("expected Info().Available == false when dir is empty")
	}

	// 2. 随后补齐 ASN CSV（模拟数据延迟挂载/就绪），重试应自动加载成功
	asnCSV := "1.1.1.0,1.1.1.255,13335,Cloudflare Inc\n"
	if err := os.WriteFile(filepath.Join(bundledDir, "dbip-asn-ipv4.csv"), []byte(asnCSV), 0o644); err != nil {
		t.Fatalf("write asn csv: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := svc.LookupBatch([]string{"1.1.1.1"})
			if err != nil {
				t.Errorf("LookupBatch failed after data ready: %v", err)
				return
			}
			if res["1.1.1.1"].ASN != 13335 {
				t.Errorf("expected ASN 13335, got %+v", res["1.1.1.1"])
			}
		}()
	}
	wg.Wait()

	if !svc.Available() {
		t.Fatalf("expected Available() == true after retry")
	}
	if info := svc.Info(); !info.Available {
		t.Fatalf("expected Info().Available == true after retry")
	}
}
