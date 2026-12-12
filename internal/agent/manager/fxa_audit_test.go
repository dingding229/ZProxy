package manager

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core"
	_ "zproxy/internal/core/proto/socks5"
	"zproxy/internal/wire"
)

// TestFXA_H03_NFTManagerDetachPreventsTableDeleteOnClose 验证 FA-A-H03：
// nft.Manager.Detach() 后，即使旧进程因 SIGTERM/异常走 Close()，也不得删除新进程正在使用的 inet zproxy 表。
func TestFXA_H03_NFTManagerDetachPreventsTableDeleteOnClose(t *testing.T) {
	runner := &scriptFakeNFTRunner{}
	nm := nft.NewWithRunner(runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()

	// 先建立一条 port hop 使 tableManaged=true
	if err := nm.SyncPortHops(ctx, []nft.PortHopRule{{Tag: "hy2", PortStart: 20000, PortEnd: 20010, TargetPort: 18443}}); err != nil {
		t.Fatalf("SyncPortHops: %v", err)
	}
	before := len(runner.scripts)

	nm.Detach()
	if err := nm.Close(ctx); err != nil {
		t.Fatalf("Close after Detach: %v", err)
	}
	runner.mu.Lock()
	afterScripts := append([]string(nil), runner.scripts[before:]...)
	runner.mu.Unlock()
	for _, s := range afterScripts {
		if strings.Contains(s, "delete table inet") {
			t.Fatalf("FA-A-H03: detached nft.Manager deleted table inet zproxy on Close: %q", s)
		}
	}
}

// TestFXA_H04_SwitchoverStopsPortHopLoopAndCloseAfterUpgradeWaits 验证 FA-A-H04：
// PrepareSwitchover / StopAccepting / CloseAfterUpgrade 必须停止 portHopLoop，
// 且 CloseAfterUpgrade 必须置位 closed、等待在途 nftSyncWG 并关闭 outbounds。
func TestFXA_H04_SwitchoverStopsPortHopLoopAndCloseAfterUpgradeWaits(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := New(t.TempDir(), log)
	defer m.Close()

	// 启动 portHopLoop（模拟存在待对账端口跳跃任务）
	m.portHopLoop.Start(context.Background(), 50*time.Millisecond, func() {}, func() bool { return true })
	if !m.portHopLoop.Running() {
		t.Fatalf("expected portHopLoop running before PrepareSwitchover")
	}

	m.PrepareSwitchover()
	if m.portHopLoop.Running() {
		t.Fatalf("FA-A-H04: PrepareSwitchover did not stop portHopLoop")
	}

	// 再次启动并验证 StopAccepting 也会停止 portHopLoop
	m.portHopLoop.Start(context.Background(), 50*time.Millisecond, func() {}, func() bool { return true })
	m.StopAccepting()
	if m.portHopLoop.Running() {
		t.Fatalf("FA-A-H04: StopAccepting did not stop portHopLoop")
	}

	// 验证 CloseAfterUpgrade 会置位 closed 并等待在途 nftSyncWG
	m.portHopLoop.Start(context.Background(), 50*time.Millisecond, func() {}, func() bool { return true })
	m.nftSyncWG.Add(1)
	var wgDone atomic.Bool
	go func() {
		time.Sleep(40 * time.Millisecond)
		wgDone.Store(true)
		m.nftSyncWG.Done()
	}()
	m.CloseAfterUpgrade()
	if !m.closed.Load() {
		t.Fatalf("FA-A-H04: CloseAfterUpgrade did not set m.closed=true")
	}
	if !wgDone.Load() {
		t.Fatalf("FA-A-H04: CloseAfterUpgrade returned before nftSyncWG finished")
	}
	if m.portHopLoop.Running() {
		t.Fatalf("FA-A-H04: CloseAfterUpgrade did not stop portHopLoop")
	}
}

type failUpdateInnerInbound struct {
	mu        sync.Mutex
	failErr   error
	lastUsers []core.User
}

func (f *failUpdateInnerInbound) Tag() string                 { return "inner-stls" }
func (f *failUpdateInnerInbound) Start(context.Context) error { return nil }
func (f *failUpdateInnerInbound) Close() error                { return nil }
func (f *failUpdateInnerInbound) UpdateUsers(users []core.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return f.failErr
	}
	f.lastUsers = append([]core.User(nil), users...)
	return nil
}

// TestFXA_H05_ShadowTLSPerUserInnerFailureCleansNewlyCreated 验证 FA-A-H05：
// w.inner.UpdateUsers 失败时，必须清理 newlyCreated 且不得启动悬空外层 ShadowTLS 监听。
func TestFXA_H05_ShadowTLSPerUserInnerFailureCleansNewlyCreated(t *testing.T) {
	inner := &failUpdateInnerInbound{failErr: errors.New("inner loopback bind failed")}
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	w := &shadowTLSPerUserInbound{
		tag:     "stls-test",
		listen:  "127.0.0.1",
		inner:   inner,
		log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		runCtx:  runCtx,
		cancel:  cancel,
		entries: make(map[int64]*perUserSTLS),
	}

	err := w.UpdateShadowTLSUsers([]wire.UserCred{
		{ID: 1, Port: 29991, Key: "k1", ShadowTLSPass: "p1"},
	})
	if err == nil {
		t.Fatalf("expected error when inner.UpdateUsers fails")
	}
	w.mu.Lock()
	remaining := len(w.entries)
	w.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("FA-A-H05: expected newlyCreated entries cleaned on inner.UpdateUsers failure, got %d entries", remaining)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestFXA_M08_PortSwapAndSocks5ConflictPreservesExisting 验证 FA-A-M08：
// 1. 单次 Apply 中两入站互换端口不会因先启后关触发 address already in use；
// 2. SOCKS5 修改端口引发 UDP 冲突时，校验失败不得摧毁原本运行的旧入站。
func TestFXA_M08_PortSwapAndSocks5ConflictPreservesExisting(t *testing.T) {
	ctx := context.Background()
	m := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.Close()

	p1 := freeTCPPort(t)
	p2 := freeTCPPort(t)
	s5Settings, _ := json.Marshal(wire.Socks5Settings{UDP: true})
	users := []wire.UserCred{{ID: 1, Username: "u1", Password: "p1"}}

	// 初始：a 监听 p1，b 监听 p2
	res := m.Apply(ctx, wire.ConfigApply{
		Revision: 1,
		Inbounds: []wire.InboundSpec{
			{Tag: "a", Protocol: wire.ProtoSocks5, Listen: "127.0.0.1", Port: p1, Settings: s5Settings, Users: users},
			{Tag: "b", Protocol: wire.ProtoSocks5, Listen: "127.0.0.1", Port: p2, Settings: s5Settings, Users: users},
		},
	})
	if !res.OK {
		t.Fatalf("initial Apply failed: %+v", res.Errors)
	}

	// 1. 互换端口：a -> p2，b -> p1
	res = m.Apply(ctx, wire.ConfigApply{
		Revision: 2,
		Inbounds: []wire.InboundSpec{
			{Tag: "a", Protocol: wire.ProtoSocks5, Listen: "127.0.0.1", Port: p2, Settings: s5Settings, Users: users},
			{Tag: "b", Protocol: wire.ProtoSocks5, Listen: "127.0.0.1", Port: p1, Settings: s5Settings, Users: users},
		},
	})
	if !res.OK {
		t.Fatalf("FA-A-M08: port swap failed: %+v", res.Errors)
	}

	// 2. 让 a 的自定义 udp_port 与 b 的 p1 冲突 -> Apply 应报错，但旧 a 仍应存活在 m.inbounds 中
	badSettings, _ := json.Marshal(map[string]any{"udp": true, "udp_port": p1})
	res = m.Apply(ctx, wire.ConfigApply{
		Revision: 3,
		Inbounds: []wire.InboundSpec{
			{Tag: "a", Protocol: wire.ProtoSocks5, Listen: "127.0.0.1", Port: p2, Settings: badSettings, Users: users},
			{Tag: "b", Protocol: wire.ProtoSocks5, Listen: "127.0.0.1", Port: p1, Settings: s5Settings, Users: users},
		},
	})
	if res.OK {
		t.Fatalf("expected conflict error for overlapping socks5 udp_port")
	}
	m.mu.Lock()
	_, aAlive := m.inbounds["a"]
	m.mu.Unlock()
	if !aAlive {
		t.Fatalf("FA-A-M08: existing inbound 'a' was destroyed before validateSocks5UDPPortConflicts")
	}
}

// TestFXA_M09_PortGuardExtraClearedBeforeAsyncSync 验证 FA-A-M09：
// Apply 返回前 pgExtraTCP/pgExtraUDP 必须已被清理（且在派生异步 SyncPortGuardNFT 之前清理）。
func TestFXA_M09_PortGuardExtraClearedBeforeAsyncSync(t *testing.T) {
	runner := &scriptFakeNFTRunner{}
	m := newTestPortGuardManager(t, t.TempDir(), runner, []int{22})
	defer m.Close()

	// 启用 PortGuard
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{
		Revision:  1,
		Enabled:   true,
		Confirmed: true,
	})

	// 构造一个必然启动失败的入站（非法端口 0 / 未知协议），Apply 完成后 pgExtra 必须为空且不会残留到异步 Sync
	_ = m.Apply(context.Background(), wire.ConfigApply{
		Revision: 2,
		Inbounds: []wire.InboundSpec{
			{Tag: "bad", Protocol: "unknown_proto", Listen: "127.0.0.1", Port: 29999},
		},
	})
	m.nftSyncWG.Wait()

	m.pgMu.Lock()
	remTCP, remUDP := len(m.pgExtraTCP), len(m.pgExtraUDP)
	m.pgMu.Unlock()
	if remTCP != 0 || remUDP != 0 {
		t.Fatalf("FA-A-M09: pgExtra not cleared: tcp=%d udp=%d", remTCP, remUDP)
	}
	// 检查最后一次 nft 同步脚本不应包含失败入站的 29999
	runner.mu.Lock()
	last := ""
	if len(runner.scripts) > 0 {
		last = runner.scripts[len(runner.scripts)-1]
	}
	runner.mu.Unlock()
	if strings.Contains(last, "29999") {
		t.Fatalf("FA-A-M09: async SyncPortGuardNFT observed stale pgExtra port 29999: %s", last)
	}
}

// TestFXA_M10_ApplyAndClearOnlineIPPolicySerialized 验证 FA-A-M10：
// ApplyOnlineIPPolicy 与 ClearOnlineIPPolicy 并发执行时，
// Clear 返回后绝不能被正在进行的旧 Apply 覆盖留下残余 tracker 策略。
func TestFXA_M10_ApplyAndClearOnlineIPPolicySerialized(t *testing.T) {
	m := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.Close()

	entered := make(chan struct{})
	release := make(chan struct{})
	m.applySnellOnlineIPPolicy = func(context.Context, wire.OnlineIPPolicy) error {
		close(entered)
		<-release
		return nil
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.ApplyOnlineIPPolicy(context.Background(), wire.OnlineIPPolicy{
			Revision: 7,
			Users: []wire.OnlineIPUserPolicy{
				{UserID: 42, MaxOnlineIPs: 1, Action: "reject", AllowedIPs: []string{"1.2.3.4"}},
			},
		})
	}()

	<-entered
	clearDone := make(chan struct{})
	go func() {
		defer close(clearDone)
		m.ClearOnlineIPPolicy(context.Background())
	}()

	// 若未串行化，ClearOnlineIPPolicy 会立刻返回并可能与 Apply 交错
	close(release)
	wg.Wait()
	<-clearDone

	// Clear 结束后，PolicyRevision 必须为 0 且 tracker 不应拒绝未列出的 IP
	if rev := m.CollectOnlineIPReport().PolicyRevision; rev != 0 {
		t.Fatalf("FA-A-M10: expected PolicyRevision=0 after Clear, got %d", rev)
	}
	if !m.tracker.IPPolicy().Allow(42, "9.9.9.9") {
		t.Fatalf("FA-A-M10: stale tracker policy survived ClearOnlineIPPolicy")
	}
}

// TestFXA_M12_PortGuardSocks5CustomUDPPorts 验证 FA-A-M12：
// collectDesiredZProxyPorts 必须包含 SOCKS5 自定义 udp_port 与 udp_fallback_port 范围，且 udp:false 时不放行 UDP。
func TestFXA_M12_PortGuardSocks5CustomUDPPorts(t *testing.T) {
	s1, _ := json.Marshal(map[string]any{
		"udp":                     true,
		"udp_port":                24000,
		"udp_fallback_port_start": 24100,
		"udp_fallback_port_end":   24102,
	})
	s2, _ := json.Marshal(map[string]any{"udp": false})
	tcp, udp := collectDesiredZProxyPorts(wire.ConfigApply{
		Inbounds: []wire.InboundSpec{
			{Tag: "s1", Protocol: wire.ProtoSocks5, Port: 1080, Settings: s1},
			{Tag: "s2", Protocol: wire.ProtoSocks5, Port: 1081, Settings: s2},
		},
	})
	has := func(list []int, target int) bool {
		for _, v := range list {
			if v == target {
				return true
			}
		}
		return false
	}
	if !has(tcp, 1080) || !has(tcp, 1081) {
		t.Fatalf("expected tcp 1080 & 1081, got %v", tcp)
	}
	for _, wantUDP := range []int{24000, 24100, 24101, 24102} {
		if !has(udp, wantUDP) {
			t.Fatalf("FA-A-M12: missing socks5 custom/fallback udp port %d in %v", wantUDP, udp)
		}
	}
	if has(udp, 1081) {
		t.Fatalf("FA-A-M12: udp:false socks5 inbound 1081 should not be in udp allow list: %v", udp)
	}
}
