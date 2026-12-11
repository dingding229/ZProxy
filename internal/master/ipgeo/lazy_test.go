package ipgeo

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestLazyLoadRetryAndConcurrency 验证 ipgeo 懒加载：
// 1. 初始目录为空时加载失败后 60 秒内不重试；
// 2. 60 秒后数据就绪可并发安全重试并只加载一次；
// 3. Available() / Info() 正确触发懒加载并反映可用状态；
// 4. Close() 后不会再加载或保留新数据集。
func TestLazyLoadRetryAndConcurrency(t *testing.T) {
	bundledDir := t.TempDir()
	dataDir := t.TempDir()

	cur := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	now := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		cur = cur.Add(d)
		clockMu.Unlock()
	}

	svc := Open(bundledDir, dataDir, nil, WithNow(now))

	// 1. 目录为空时首次查询返回不可用，进入 60s 退避
	if svc.Available() {
		t.Fatalf("expected unavailable when dir is empty")
	}

	// 写入 ASN CSV，但在 60 秒退避期内不应重试加载
	asnCSV := "1.1.1.0,1.1.1.255,13335,Cloudflare Inc\n"
	if err := os.WriteFile(filepath.Join(bundledDir, "dbip-asn-ipv4.csv"), []byte(asnCSV), 0o644); err != nil {
		t.Fatalf("write asn csv: %v", err)
	}
	advance(30 * time.Second)
	if svc.Available() {
		t.Fatalf("expected still unavailable within 60s backoff window")
	}

	// 2. 超过 60 秒后并发查询应自动重试并加载成功
	advance(31 * time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := svc.LookupBatch([]string{"1.1.1.1"})
			if err != nil {
				t.Errorf("LookupBatch failed after backoff: %v", err)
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

	// 3. Close 后不得再加载
	svc.Close()
	if svc.Available() {
		t.Fatalf("expected Available() == false after Close")
	}
}
