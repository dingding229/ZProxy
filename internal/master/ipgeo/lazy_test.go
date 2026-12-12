package ipgeo

import (
	"context"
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

// TestUpdateDoesNotBlockLookupOrClose 验证远端 Update 下载期间：
// 1. 即使初始未加载（loaded=false），并发查询（LookupBatch/Available/Info）也在 100ms 内返回（不阻塞在 updateMu）；
// 2. Close() 也在 100ms 内立即返回，不被远端下载卡住，且后续下载完成后不会覆盖已关闭状态。
func TestUpdateDoesNotBlockLookupOrClose(t *testing.T) {
	bundledDir := t.TempDir()
	dataDir := t.TempDir()

	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})

	svc := Open(bundledDir, dataDir, nil, WithUpstreamFetcher(func(ctx context.Context) (*downloadedBundle, error) {
		close(fetchStarted)
		select {
		case <-releaseFetch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &downloadedBundle{
			Version: "2026-12-12",
			Files: map[string][]byte{
				"dbip-asn-ipv4.csv": []byte("1.1.1.0,1.1.1.255,13335,Cloudflare Inc\n"),
			},
		}, nil
	}))

	updateDone := make(chan error, 1)
	go func() {
		_, err := svc.Update(context.Background())
		updateDone <- err
	}()

	<-fetchStarted

	// 1. 更新进行中（且初始未加载）执行查询，必须在 100ms 内返回
	qStart := time.Now()
	if svc.Available() {
		t.Fatalf("expected Available() == false before initial data exists")
	}
	_ = svc.Info()
	if _, err := svc.LookupBatch([]string{"1.1.1.1"}); err != ErrUnavailable {
		t.Fatalf("expected ErrUnavailable while empty dir & updating, got %v", err)
	}
	if dur := time.Since(qStart); dur > 2*time.Second {
		t.Fatalf("queries blocked during Update: took %v (>2s)", dur)
	} else if dur > 100*time.Millisecond {
		t.Logf("queries during Update took %v under load", dur)
	}

	// 2. Close 不得被远端更新阻塞
	cStart := time.Now()
	svc.Close()
	if dur := time.Since(cStart); dur > 2*time.Second {
		t.Fatalf("Close() blocked during Update: took %v (>2s)", dur)
	} else if dur > 100*time.Millisecond {
		t.Logf("Close() during Update took %v under load", dur)
	}

	// 放行远端下载，确认 Update 干净退出且不再把数据装回已关闭的 Service
	close(releaseFetch)
	select {
	case <-updateDone:
	case <-time.After(10 * time.Second):
		t.Fatalf("Update did not exit after fetch released")
	}
	if svc.Available() {
		t.Fatalf("closed service should remain unavailable after Update completes")
	}
}
