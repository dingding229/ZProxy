package manager

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core"
	"zproxy/internal/wire"
)

type fr10StubInbound struct{ tag string }

func (s *fr10StubInbound) Tag() string               { return s.tag }
func (s *fr10StubInbound) Start(context.Context) error { return nil }
func (s *fr10StubInbound) UpdateUsers([]core.User) error { return nil }
func (s *fr10StubInbound) Close() error              { return nil }

type n20RunnerFunc func(ctx context.Context, stdin string, args ...string) ([]byte, error)

func (f n20RunnerFunc) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	return f(ctx, stdin, args...)
}

func TestN20PendingPortHopReconcileDrivenByLoopAndVisibleStatus(t *testing.T) {
	var probeAttempts atomic.Int32
	var flushed atomic.Bool

	nftMgr := nft.NewWithRunner(n20RunnerFunc(func(_ context.Context, stdin string, args ...string) ([]byte, error) {
		if len(args) >= 2 && args[0] == "list" && args[1] == "chain" {
			if probeAttempts.Add(1) == 1 {
				// 首次探测失败（非权限类瞬时故障，如 netlink 忙）
				return nil, errors.New("nft list chain failed: netlink busy")
			}
			// 恢复后探测发现残留 prerouting 链
			return []byte("table inet zproxy { chain prerouting { udp dport 20000-20010 redirect to :18106 } }\n"), nil
		}
		if strings.Contains(stdin, "flush chain inet zproxy prerouting") {
			flushed.Store(true)
		}
		return nil, nil
	}), slog.Default())

	m := New(t.TempDir(), slog.Default())
	defer m.Close()
	m.nftMgr = nftMgr
	m.portHopTickDur = 20 * time.Millisecond

	var warnNotified atomic.Int32
	m.SetOnRuntimeWarnChange(func() {
		warnNotified.Add(1)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. 首次空配置 Apply：探测失败 -> 结果与 CurrentConfigResult 必须包含可见 nft:port_hops 待对账告警，且启动后台维护循环
	res := m.Apply(ctx, wire.ConfigApply{Revision: 1})
	foundWarn := false
	for _, e := range res.Errors {
		if e.Tag == "nft:port_hops" && strings.Contains(e.Error, "reconciliation pending") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected visible nft:port_hops pending warning in Apply result, got %+v", res.Errors)
	}
	if !m.portHopLoop.Running() {
		t.Fatalf("expected portHopLoop to be running when reconciliation is pending")
	}
	curRes, ok := m.CurrentConfigResult()
	if !ok {
		t.Fatalf("expected CurrentConfigResult ok=true")
	}
	foundCurWarn := false
	for _, e := range curRes.Errors {
		if e.Tag == "nft:port_hops" {
			foundCurWarn = true
		}
	}
	if !foundCurWarn {
		t.Fatalf("expected visible nft:port_hops warning in CurrentConfigResult, got %+v", curRes.Errors)
	}

	// 2. 无需再次调用 Apply，维护循环到期后自动重试并清理残留链、通知告警清除并自动休眠退出
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if flushed.Load() && !m.nftMgr.PortHopReconcilePending() && !m.portHopLoop.Running() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !flushed.Load() {
		t.Fatalf("expected background maintenance loop to retry and flush stale prerouting chain")
	}
	if m.nftMgr.PortHopReconcilePending() {
		t.Fatalf("expected PortHopReconcilePending=false after flush")
	}
	if m.portHopLoop.Running() {
		t.Fatalf("expected portHopLoop to auto-sleep after reconciliation succeeded")
	}
	if warnNotified.Load() == 0 {
		t.Fatalf("expected onRuntimeWarnChange notified when pending reconciliation cleared")
	}
	curRes2, _ := m.CurrentConfigResult()
	for _, e := range curRes2.Errors {
		if e.Tag == "nft:port_hops" {
			t.Fatalf("expected nft:port_hops warning cleared after reconciliation, got %+v", curRes2.Errors)
		}
	}
}

// TestFR10NoPortHopsPermissionDeniedDoesNotFailApply 验证 FR10-J：
// 无期望端口跳跃时，nft 权限不足（ErrNoPermission）只记 WARN 并在后台退避重试，
// 不得写入 ConfigResult.Errors 阻断配置应用；而配置了端口跳跃时仍按原语义上报该入站告警。
func TestFR10NoPortHopsPermissionDeniedDoesNotFailApply(t *testing.T) {
	nftMgr := nft.NewWithRunner(n20RunnerFunc(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return nil, nft.ErrNoPermission
	}), slog.Default())

	m := New(t.TempDir(), slog.Default())
	defer m.Close()
	m.nftMgr = nftMgr
	m.portHopTickDur = 20 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. 无期望端口跳跃：ErrNoPermission 不应进入 Apply/CurrentConfigResult 错误，但后台重试循环仍保持运行
	res := m.Apply(ctx, wire.ConfigApply{Revision: 1})
	if !res.OK || len(res.Errors) != 0 {
		t.Fatalf("expected clean Apply OK without nft:port_hops error on ErrNoPermission, got %+v", res)
	}
	if !m.portHopLoop.Running() {
		t.Fatalf("expected portHopLoop to stay running for bounded retry on ErrNoPermission")
	}
	curRes, ok := m.CurrentConfigResult()
	if !ok {
		t.Fatalf("expected CurrentConfigResult ok=true")
	}
	for _, e := range curRes.Errors {
		if e.Tag == "nft:port_hops" {
			t.Fatalf("expected no nft:port_hops error in CurrentConfigResult on ErrNoPermission, got %+v", curRes.Errors)
		}
	}

	// 2. 配置了期望端口跳跃（Hysteria2 + port_hop_start/port_hop_end）：ErrNoPermission 仍须在该入站 Tag 上上报失败告警
	hopSpec := wire.InboundSpec{
		Tag:      "hy2-hop",
		Protocol: wire.ProtoHysteria2,
		Listen:   "127.0.0.1",
		Port:     18443,
		Settings: json.RawMessage(`{"port_hop_start":20000,"port_hop_end":20010}`),
		Users:    []wire.UserCred{{ID: 1, Name: "u1", Password: "p1"}},
	}
	m.mu.Lock()
	m.inbounds[hopSpec.Tag] = &managedInbound{
		spec:    hopSpec,
		inbound: &fr10StubInbound{tag: hopSpec.Tag},
	}
	m.mu.Unlock()
	res2 := m.Apply(ctx, wire.ConfigApply{
		Revision: 2,
		Inbounds: []wire.InboundSpec{hopSpec},
	})
	foundHopErr := false
	for _, e := range res2.Errors {
		if e.Tag == "hy2-hop" && strings.Contains(e.Error, "port hopping unavailable") {
			foundHopErr = true
		}
	}
	if !foundHopErr {
		t.Fatalf("expected hy2-hop port hopping unavailable error when hops configured, got %+v", res2.Errors)
	}
}
