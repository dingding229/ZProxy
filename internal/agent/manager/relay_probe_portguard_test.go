package manager

import (
	"context"
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestSetTempRelayProbePortAllowAndRevoke(t *testing.T) {
	r := &scriptFakeNFTRunner{}
	m := newTestPortGuardManager(t, t.TempDir(), r, []int{22})
	defer m.Close()

	// 激活端口防护（先 pending 再 confirm → active）
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{
		Revision:   1,
		Enabled:    true,
		ConfirmSec: 30,
		Ports:      []wire.PortGuardPort{{Proto: "tcp", Port: 80}},
	})
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{
		Revision:  1,
		Enabled:   true,
		Confirmed: true,
		Ports:     []wire.PortGuardPort{{Proto: "tcp", Port: 80}},
	})
	if st := m.CollectPortGuardReport(false).State; st != "active" {
		t.Fatalf("expected active portguard, got %s", st)
	}

	// 临时放行探测端口：仅内存态生效，不改持久化配置和版本号
	m.SetTempRelayProbePort(context.Background(), 45678)
	if !strings.Contains(r.lastScript(), "45678") {
		t.Fatalf("expected temp relay probe port 45678 in nft script:\n%s", r.lastScript())
	}
	if rev := m.CollectPortGuardReport(false).Revision; rev != 1 {
		t.Fatalf("temp relay probe port must NOT change portguard revision, got %d", rev)
	}

	// 监听关闭后撤回临时放行
	m.SetTempRelayProbePort(context.Background(), 0)
	if strings.Contains(r.lastScript(), "45678") {
		t.Fatalf("expected temp relay probe port 45678 removed after revoke:\n%s", r.lastScript())
	}
}
