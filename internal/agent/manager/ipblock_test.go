package manager

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core"
	"zproxy/internal/wire"
)

type nopInbound struct{ tag string }

func (n *nopInbound) Tag() string                       { return n.tag }
func (n *nopInbound) Start(context.Context) error       { return nil }
func (n *nopInbound) UpdateUsers([]core.User) error     { return nil }
func (n *nopInbound) Close() error                      { return nil }

type scriptFakeNFTRunner struct {
	mu      sync.Mutex
	failN   int
	failErr error
	scripts []string
}

func (r *scriptFakeNFTRunner) Run(ctx context.Context, stdin string, _ ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scripts = append(r.scripts, stdin)
	if r.failN > 0 {
		r.failN--
		return nil, r.failErr
	}
	return nil, nil
}

func (r *scriptFakeNFTRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.scripts)
}

func (r *scriptFakeNFTRunner) lastScript() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.scripts) == 0 {
		return ""
	}
	return r.scripts[len(r.scripts)-1]
}

func TestIPBlockResidentLoopRetryExpiryAndIndependentCtx(t *testing.T) {
	runner := &scriptFakeNFTRunner{
		failN:   2,
		failErr: errors.New("nft transient busy"),
	}

	m := New(t.TempDir(), slog.Default())
	// 停止默认 10s 循环，换用 20ms 周期与假 runner 启动测试循环
	m.stopIPBlockMaintenanceLoop()
	m.ipBlockNFT = nft.NewIPBlockManagerWithRunner(runner, slog.Default())
	m.ipBlockTickDur = 20 * time.Millisecond
	m.mu.Lock()
	m.inbounds["vless-1"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "vless-1", Protocol: wire.ProtoVLESS, Port: 443},
		inbound: &nopInbound{tag: "vless-1"},
	}
	m.mu.Unlock()
	m.startIPBlockMaintenanceLoop()
	defer m.Close()

	// 1. 验证即使传入已取消的 sessCtx（模拟主控断连瞬间），SyncIPBlockNFT 仍使用独立超时 ctx 并进入重试直至成功。
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	// 设置 2 秒后到期，确保前 3 次重试在到期前完成，随后到期由常驻循环自动清理。
	expAt := time.Now().Add(2 * time.Second).Unix()
	m.ApplyIPBlocks(cancelledCtx, wire.IPBlockApply{
		Revision: 1,
		Entries: []wire.IPBlockEntry{
			{ID: 1, Prefix: "203.0.113.55/32", ExpiresAt: expAt},
		},
	})

	// 初始 1 次 + 退避重试 2 次 -> 第 3 次应成功写入 blocked_v4
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runner.count() >= 3 && strings.Contains(runner.lastScript(), "203.0.113.55/32") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if runner.count() < 3 || !strings.Contains(runner.lastScript(), "203.0.113.55/32") {
		t.Fatalf("expected backoff retry to succeed with blocked_v4, calls=%d last=\n%s", runner.count(), runner.lastScript())
	}

	// 2. 无任何主控会话（不调用 CollectIPBlockReport）：等待条目自然到期，常驻循环必须自动删表解除内核拦截。
	callsBeforeExpiry := runner.count()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runner.count() > callsBeforeExpiry && strings.Contains(runner.lastScript(), "delete table inet zproxy_ipblock") && !strings.Contains(runner.lastScript(), "203.0.113.55/32") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if runner.count() <= callsBeforeExpiry || strings.Contains(runner.lastScript(), "203.0.113.55/32") || !strings.Contains(runner.lastScript(), "delete table inet zproxy_ipblock") {
		t.Fatalf("expected resident loop to flush expired nft table without WS session, calls=%d last=\n%s", runner.count(), runner.lastScript())
	}
}

func TestCollectAllListeningPortsXrayXHTTPH3(t *testing.T) {
	m := New(t.TempDir(), slog.Default())
	defer m.Close()

	h3Settings, _ := json.Marshal(wire.VLESSSettings{
		Transport: wire.TransportSettings{Type: "xhttp"},
		Security:  wire.SecuritySettings{Type: "tls", ALPN: []string{"h3"}},
	})
	tcpSettings, _ := json.Marshal(wire.VLESSSettings{
		Transport: wire.TransportSettings{Type: "xhttp"},
		Security:  wire.SecuritySettings{Type: "tls", ALPN: []string{"h2"}},
	})

	m.mu.Lock()
	m.inbounds["vless-h3"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "vless-h3", Protocol: wire.ProtoVLESS, Port: 8443, Settings: h3Settings},
		inbound: &nopInbound{tag: "vless-h3"},
	}
	m.inbounds["vless-h2"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "vless-h2", Protocol: wire.ProtoVLESS, Port: 9443, Settings: tcpSettings},
		inbound: &nopInbound{tag: "vless-h2"},
	}
	m.mu.Unlock()

	tcpPorts, udpPorts := m.collectAllListeningPorts()
	if len(tcpPorts) != 2 {
		t.Fatalf("expected 2 tcp ports, got %v", tcpPorts)
	}
	if len(udpPorts) != 1 || udpPorts[0] != 8443 {
		t.Fatalf("expected udp port [8443] for xhttp+tls+h3, got %v", udpPorts)
	}
}

func TestIPBlockLeaseRenewalAndDowngradeCleanup(t *testing.T) {
	runner := &scriptFakeNFTRunner{}
	m := New(t.TempDir(), slog.Default())
	m.stopIPBlockMaintenanceLoop()
	m.ipBlockNFT = nft.NewIPBlockManagerWithRunner(runner, slog.Default())
	m.ipBlockNFT.SetLeaseDuration(3 * time.Second)
	m.ipBlockLeaseDur = 3 * time.Second
	m.ipBlockRenewDur = 1 * time.Second
	m.ipBlockTickDur = 100 * time.Millisecond
	m.mu.Lock()
	m.inbounds["vless-1"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "vless-1", Protocol: wire.ProtoVLESS, Port: 443},
		inbound: &nopInbound{tag: "vless-1"},
	}
	m.mu.Unlock()
	m.startIPBlockMaintenanceLoop()
	defer m.Close()

	// 永久条目下发后应携带 timeout 3s
	m.ApplyIPBlocks(context.Background(), wire.IPBlockApply{
		Revision: 1,
		Entries:  []wire.IPBlockEntry{{ID: 1, Prefix: "203.0.113.77/32"}},
	})
	if runner.count() < 1 || !strings.Contains(runner.lastScript(), "203.0.113.77/32 timeout 3s") {
		t.Fatalf("expected initial lease script with timeout 3s, got:\n%s", runner.lastScript())
	}

	// 等待超过 1s 续租周期，常驻循环应自动续租一次（count 增加）
	initialCount := runner.count()
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runner.count() > initialCount {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if runner.count() <= initialCount {
		t.Fatalf("expected resident loop to renew lease, calls stayed at %d", initialCount)
	}

	// 降级清理必须直接删表
	m.CleanupIPBlockNFTForDowngrade()
	if !strings.Contains(runner.lastScript(), "delete table inet zproxy_ipblock") {
		t.Fatalf("expected downgrade cleanup to delete table, got:\n%s", runner.lastScript())
	}
}
