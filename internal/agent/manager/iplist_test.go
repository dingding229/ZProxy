package manager

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/wire"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestIPListDownloadVerifyPersistGCRetryAndUserspaceOnly(t *testing.T) {
	body1 := []byte("203.0.113.0/24\n2001:db8:1::/48\n")
	sha1 := shaHex(body1)
	body2 := []byte("198.51.100.0/24\n")
	sha2 := shaHex(body2)

	var failSecond atomic.Bool
	failSecond.Store(true)
	var authSaw atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		authSaw.Store(true)
		switch r.URL.Path {
		case "/api/agent/ip-lists/" + sha1:
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write(body1)
			_ = gz.Close()
		case "/api/agent/ip-lists/" + sha2:
			if failSecond.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(body2)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	runner := &scriptFakeNFTRunner{}
	m := New(dataDir, slog.Default())
	m.stopIPBlockMaintenanceLoop()
	m.ipListNFT = nft.NewIPListManagerWithRunner(runner, slog.Default())
	m.ipListNFT.SetLeaseDuration(3 * time.Second)
	m.ipBlockLeaseDur = 3 * time.Second
	m.ipBlockRenewDur = 1 * time.Second
	m.ipBlockTickDur = 50 * time.Millisecond
	m.SetIPListDownloadConfig(srv.URL, "test-tok", srv.Client())
	m.mu.Lock()
	m.inbounds["vless-1"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "vless-1", Protocol: wire.ProtoVLESS, Port: 443},
		inbound: &nopInbound{tag: "vless-1"},
	}
	m.mu.Unlock()
	m.startIPBlockMaintenanceLoop()
	defer m.Close()

	var stateNotified atomic.Int32
	m.SetOnIPListStateChange(func() { stateNotified.Add(1) })

	// 1. 首次下发：异步 worker gzip 下载 + SHA256/条数校验 + 落盘 + 用户态与 nft 生效
	m.ApplyIPLists(context.Background(), wire.IPListApply{
		Revision: 10,
		Lists: []wire.IPListSpec{
			{ID: 1, SHA256: sha1, Count: 2, Observe: false},
		},
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if m.ipBlocker.IsBlocked(netip.MustParseAddr("203.0.113.42")) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !authSaw.Load() {
		t.Fatalf("expected Bearer token header on download")
	}
	if !m.ipBlocker.IsBlocked(netip.MustParseAddr("203.0.113.42")) {
		t.Fatalf("expected 203.0.113.42 to be blocked")
	}
	rep, ok := m.CollectIPListReport(true)
	if !ok || rep.State != "ok" || rep.Revision != 10 {
		t.Fatalf("unexpected report after rev 10: ok=%v rep=%+v", ok, rep)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "ip-lists", sha1+".txt")); err != nil {
		t.Fatalf("expected persisted body file: %v", err)
	}

	// 2. 旧 revision 被忽略
	m.ApplyIPLists(context.Background(), wire.IPListApply{Revision: 5, Lists: nil})
	time.Sleep(50 * time.Millisecond)
	if !m.ipBlocker.IsBlocked(netip.MustParseAddr("203.0.113.42")) {
		t.Fatalf("stale revision should not clear active lists")
	}

	// 3. 下载失败：保留旧名单生效、上报 error、恢复后重试自动生效并 GC 旧文件
	m.ApplyIPLists(context.Background(), wire.IPListApply{
		Revision: 11,
		Lists: []wire.IPListSpec{
			{ID: 2, SHA256: sha2, Count: 1, Observe: false},
		},
	})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		repErr, ok := m.CollectIPListReport(true)
		if ok && repErr.State == "error" && repErr.Revision == 11 && repErr.Error != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !m.ipBlocker.IsBlocked(netip.MustParseAddr("203.0.113.42")) {
		t.Fatalf("previous list must remain active during download failure")
	}
	repErr, ok := m.CollectIPListReport(true)
	if !ok || repErr.State != "error" || repErr.Revision != 11 || repErr.Error == "" {
		t.Fatalf("expected error report for rev 11, got ok=%v rep=%+v", ok, repErr)
	}

	// 允许下载成功并提前触发 worker 重试
	failSecond.Store(false)
	m.ipListStateMu.Lock()
	m.ipListDLRetryAt = time.Now().Add(-time.Second)
	m.ipListStateMu.Unlock()
	select {
	case m.ipListWakeCh <- struct{}{}:
	default:
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if m.ipBlocker.IsBlocked(netip.MustParseAddr("198.51.100.8")) {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !m.ipBlocker.IsBlocked(netip.MustParseAddr("198.51.100.8")) {
		t.Fatalf("expected download retry to apply rev 11")
	}
	if m.ipBlocker.IsBlocked(netip.MustParseAddr("203.0.113.42")) {
		t.Fatalf("expected old list to be replaced after rev 11 applied")
	}
	// 旧的 sha1.txt 应被 GC 清理
	if _, err := os.Stat(filepath.Join(dataDir, "ip-lists", sha1+".txt")); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced %s.txt to be GC'd, err=%v", sha1, err)
	}

	// 4. 模拟重启后从磁盘加载（无主控连接）：LoadIPLists 应恢复 rev 11 并生效
	m2 := New(dataDir, slog.Default())
	defer m2.Close()
	if err := m2.LoadIPLists(); err != nil {
		t.Fatalf("LoadIPLists: %v", err)
	}
	if !m2.ipBlocker.IsBlocked(netip.MustParseAddr("198.51.100.8")) {
		t.Fatalf("expected persisted list to be active after restart LoadIPLists")
	}

	// 5. 无 nft 时降级为 userspace_only，用户态仍生效
	noNFTRunner := &scriptFakeNFTRunner{failN: 100, failErr: nft.ErrUnavailable}
	m2.stopIPBlockMaintenanceLoop()
	m2.ipListNFT = nft.NewIPListManagerWithRunner(noNFTRunner, slog.Default())
	m2.mu.Lock()
	m2.inbounds["vless-1"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "vless-1", Protocol: wire.ProtoVLESS, Port: 443},
		inbound: &nopInbound{tag: "vless-1"},
	}
	m2.mu.Unlock()
	m2.SyncIPListNFT(context.Background())
	repUS, ok := m2.CollectIPListReport(true)
	if !ok || repUS.State != "userspace_only" {
		t.Fatalf("expected userspace_only when nft unavailable, got ok=%v rep=%+v", ok, repUS)
	}
	if !m2.ipBlocker.IsBlocked(netip.MustParseAddr("198.51.100.8")) {
		t.Fatalf("user-space blocking must remain active in userspace_only mode")
	}
}

func TestIPListWorkerNonBlockingLatestWinsAndMaintenanceIndependent(t *testing.T) {
	bodySlow := []byte("203.0.113.0/24\n")
	shaSlow := shaHex(bodySlow)
	bodyFast := []byte("198.51.100.0/24\n")
	shaFast := shaHex(bodyFast)

	slowStarted := make(chan struct{}, 1)
	slowCanceled := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/ip-lists/" + shaSlow:
			select {
			case slowStarted <- struct{}{}:
			default:
			}
			// 模拟下载长时间卡住，直到请求上下文被取消
			<-r.Context().Done()
			select {
			case slowCanceled <- struct{}{}:
			default:
			}
			return
		case "/api/agent/ip-lists/" + shaFast:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(bodyFast)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ipBlockRunner := &scriptFakeNFTRunner{}
	ipListRunner := &scriptFakeNFTRunner{}
	m := New(t.TempDir(), slog.Default())
	m.stopIPBlockMaintenanceLoop()
	m.ipBlockNFT = nft.NewIPBlockManagerWithRunner(ipBlockRunner, slog.Default())
	m.ipBlockNFT.SetLeaseDuration(3 * time.Second)
	m.ipListNFT = nft.NewIPListManagerWithRunner(ipListRunner, slog.Default())
	m.ipBlockLeaseDur = 3 * time.Second
	m.ipBlockRenewDur = 300 * time.Millisecond
	m.ipBlockTickDur = 50 * time.Millisecond
	m.SetIPListDownloadConfig(srv.URL, "tok", srv.Client())
	m.mu.Lock()
	m.inbounds["vless-1"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "vless-1", Protocol: wire.ProtoVLESS, Port: 443},
		inbound: &nopInbound{tag: "vless-1"},
	}
	m.mu.Unlock()
	m.startIPBlockMaintenanceLoop()
	defer m.Close()

	// 先激活一条 ipblock 条目，方便观察 ipblock 维护循环续租是否继续工作
	m.ApplyIPBlocks(context.Background(), wire.IPBlockApply{
		Revision: 1,
		Entries:  []wire.IPBlockEntry{{ID: 1, Prefix: "203.0.113.99/32"}},
	})
	ipBlockCallsBefore := ipBlockRunner.count()

	// 1. 下发一个会卡住的 rev=1 清单：ApplyIPLists 必须立刻返回，不阻塞同队列操作
	start := time.Now()
	m.ApplyIPLists(context.Background(), wire.IPListApply{
		Revision: 1,
		Lists:    []wire.IPListSpec{{ID: 1, SHA256: shaSlow, Count: 1}},
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ApplyIPLists blocked caller for %v", elapsed)
	} else if elapsed > 100*time.Millisecond {
		t.Logf("ApplyIPLists took %v under load", elapsed)
	}
	select {
	case <-slowStarted:
	case <-time.After(10 * time.Second):
		t.Fatalf("slow download did not start")
	}

	// 2. 下载卡住期间，KickUserIP 立即执行且不受阻塞
	kickStart := time.Now()
	m.KickUserIP(context.Background(), wire.OnlineIPKick{UserID: 1, IP: "203.0.113.5", DurationSec: 60})
	if elapsed := time.Since(kickStart); elapsed > 2*time.Second {
		t.Fatalf("KickUserIP blocked for %v while IPList download hung", elapsed)
	} else if elapsed > 100*time.Millisecond {
		t.Logf("KickUserIP took %v under load", elapsed)
	}

	// 3. 下载卡住期间，ipblock 维护循环照常续租（不受 IPList 下载影响）
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if ipBlockRunner.count() > ipBlockCallsBefore {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if ipBlockRunner.count() <= ipBlockCallsBefore {
		t.Fatalf("ipblock maintenance loop stalled while IPList download hung (calls=%d)", ipBlockRunner.count())
	}

	// 4. 新清单 rev=2 到达：立即取消卡住的 rev=1 下载，并生效 rev=2；旧清单不会覆盖新清单
	m.ApplyIPLists(context.Background(), wire.IPListApply{
		Revision: 2,
		Lists:    []wire.IPListSpec{{ID: 2, SHA256: shaFast, Count: 1}},
	})
	select {
	case <-slowCanceled:
	case <-time.After(10 * time.Second):
		t.Fatalf("in-flight old rev=1 download was not canceled when rev=2 arrived")
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if m.ipBlocker.IsBlocked(netip.MustParseAddr("198.51.100.7")) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !m.ipBlocker.IsBlocked(netip.MustParseAddr("198.51.100.7")) {
		t.Fatalf("rev=2 fast list did not apply")
	}
	if m.ipBlocker.IsBlocked(netip.MustParseAddr("203.0.113.7")) {
		t.Fatalf("old rev=1 list must not overwrite rev=2")
	}
}
