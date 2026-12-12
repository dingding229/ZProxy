package manager

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/portguard"
	"zproxy/internal/wire"
)

func newTestPortGuardManager(t *testing.T, dataDir string, fakeRunner *scriptFakeNFTRunner, sshPorts []int) *Manager {
	t.Helper()
	m := New(dataDir, slog.Default())
	m.stopPortGuardLoop()
	m.portGuardNFT = nft.NewPortGuardManagerWithRunner(fakeRunner, slog.Default())
	m.portGuardNFT.SetLeaseDuration(3 * time.Second)
	m.pgRenewDur = 1 * time.Second

	// 注入自定义 /proc 供 SSH 检测
	procRoot := filepath.Join(t.TempDir(), "proc")
	_ = os.MkdirAll(filepath.Join(procRoot, "net"), 0o755)
	if len(sshPorts) > 0 {
		var sb strings.Builder
		sb.WriteString("  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n")
		pdir := filepath.Join(procRoot, "100")
		fdDir := filepath.Join(pdir, "fd")
		_ = os.MkdirAll(fdDir, 0o755)
		_ = os.WriteFile(filepath.Join(pdir, "comm"), []byte("sshd\n"), 0o644)
		for i, p := range sshPorts {
			inode := 2000 + i
			sb.WriteString("   0: 00000000:" + strings.ToUpper(hexPort(p)) + " 00000000:0000 0A 0:0 0:0 0 0 0 " + itoa(inode) + "\n")
			_ = os.Symlink("socket:["+itoa(inode)+"]", filepath.Join(fdDir, itoa(i+3)))
		}
		_ = os.WriteFile(filepath.Join(procRoot, "net", "tcp"), []byte(sb.String()), 0o644)
	}
	m.pgScanner = &portguard.Scanner{
		ProcRoot:       procRoot,
		SSHDConfigPath: filepath.Join(t.TempDir(), "none"),
		ProbeNFT:       func(context.Context) (bool, string, string) { return true, "", "" },
	}
	m.startPortGuardLoop()
	return m
}

func hexPort(p int) string {
	const digits = "0123456789abcdef"
	b := [4]byte{
		digits[(p>>12)&0xf],
		digits[(p>>8)&0xf],
		digits[(p>>4)&0xf],
		digits[p&0xf],
	}
	return string(b[:])
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestPortGuardStateMachinePendingConfirmRelaxRevertOffLocalAndCorrupt(t *testing.T) {
	// 1. 识别不到 SSH 且无手动 ssh_ports → 拒绝开启并报 ssh_unknown
	r0 := &scriptFakeNFTRunner{}
	mNoSSH := newTestPortGuardManager(t, t.TempDir(), r0, nil)
	defer mNoSSH.Close()
	mNoSSH.ApplyPortGuard(context.Background(), wire.PortGuardApply{Revision: 1, Enabled: true, ConfirmSec: 10})
	rep0 := mNoSSH.CollectPortGuardReport(false)
	if rep0.State != "error" || rep0.Reason != "ssh_unknown" {
		t.Fatalf("expected error/ssh_unknown when no ssh detected, got %+v", rep0)
	}

	// 2. 正常开启：新版本（无本地记录）即使 confirmed=true 也必须先走 pending
	dataDir := t.TempDir()
	r := &scriptFakeNFTRunner{}
	m := newTestPortGuardManager(t, dataDir, r, []int{22})
	defer m.Close()

	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{
		Revision:   1,
		Enabled:    true,
		Confirmed:  true, // 重装/无记录场景应强制走 pending
		ConfirmSec: 10,
		Ports:      []wire.PortGuardPort{{Proto: "tcp", Port: 80}},
	})
	rep := m.CollectPortGuardReport(false)
	if rep.State != "pending" || rep.Revision != 1 || rep.DeadlineIn <= 0 {
		t.Fatalf("expected pending on fresh node even with confirmed=true, got %+v", rep)
	}

	// 3. 同一 revision 下发 confirmed=true → 转 active
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{
		Revision:  1,
		Enabled:   true,
		Confirmed: true,
		Ports:     []wire.PortGuardPort{{Proto: "tcp", Port: 80}},
	})
	rep = m.CollectPortGuardReport(false)
	if rep.State != "active" || rep.ActiveRevision != 1 {
		t.Fatalf("expected active after confirm, got %+v", rep)
	}

	// 4. 纯放宽（新增 8080 端口，保留 80）→ 直接生效 active，不进 pending
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{
		Revision:   2,
		Enabled:    true,
		Confirmed:  false,
		ConfirmSec: 10,
		Ports:      []wire.PortGuardPort{{Proto: "tcp", Port: 80}, {Proto: "tcp", Port: 8080}},
	})
	rep = m.CollectPortGuardReport(false)
	if rep.State != "active" || rep.Revision != 2 || rep.ActiveRevision != 2 {
		t.Fatalf("expected pure relaxation to go directly active, got %+v", rep)
	}

	// 5. 收紧（去掉 8080，confirm_sec=1）→ pending → 到期自动回滚到 rev 2（reverted），迟到的 confirm 被忽略
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{
		Revision:   3,
		Enabled:    true,
		Confirmed:  false,
		ConfirmSec: 1,
		Ports:      []wire.PortGuardPort{{Proto: "tcp", Port: 80}},
	})
	if st := m.CollectPortGuardReport(false).State; st != "pending" {
		t.Fatalf("expected tightening to enter pending, got %q", st)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if m.CollectPortGuardReport(false).State == "reverted" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	rep = m.CollectPortGuardReport(false)
	if rep.State != "reverted" || rep.ActiveRevision != 2 {
		t.Fatalf("expected reverted with ActiveRevision=2, got %+v", rep)
	}
	// 迟到的 rev 3 确认必须被忽略
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{Revision: 3, Enabled: true, Confirmed: true})
	if st := m.CollectPortGuardReport(false).State; st != "reverted" {
		t.Fatalf("late confirm on reverted rev must be ignored, got %q", st)
	}

	// 6. 本地 -portguard-off：2 秒内运行中的 Agent 自动检测到 off_local 并删表
	if err := WritePortGuardOffLocal(dataDir); err != nil {
		t.Fatalf("WritePortGuardOffLocal: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if m.CollectPortGuardReport(false).State == "off_local" &&
			strings.Contains(r.lastScript(), "delete table inet zproxy_portguard") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if rep := m.CollectPortGuardReport(false); rep.State != "off_local" {
		t.Fatalf("expected running agent to pick up off_local within 2s, got %+v", rep)
	}
	if !strings.Contains(r.lastScript(), "delete table inet zproxy_portguard") {
		t.Fatalf("expected off_local to delete table, last script:\n%s", r.lastScript())
	}
	// 同版本或更小版本无法解除 off_local
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{Revision: 3, Enabled: true, Confirmed: true})
	if st := m.CollectPortGuardReport(false).State; st != "off_local" {
		t.Fatalf("same revision must not clear off_local, got %q", st)
	}

	// 7. 模拟重启时发现 pending 剩余时间 > confirm_sec（时钟回拨）→ 立即恢复
	dirClock := t.TempDir()
	diskClock := portGuardDiskState{
		State:             "pending",
		Revision:          5,
		PendingConfig:     &wire.PortGuardApply{Revision: 5, Enabled: true, ConfirmSec: 60},
		PendingDeadline:   time.Now().Unix() + 3600, // 剩余 3600 > 60，说明时钟回拨
		PendingConfirmSec: 60,
	}
	bClock, _ := json.Marshal(diskClock)
	_ = os.WriteFile(filepath.Join(dirClock, "portguard.json"), bClock, 0o600)
	rClock := &scriptFakeNFTRunner{}
	mClock := newTestPortGuardManager(t, dirClock, rClock, []int{22})
	defer mClock.Close()
	if err := mClock.LoadPortGuard(); err != nil {
		t.Fatalf("LoadPortGuard: %v", err)
	}
	if st := mClock.CollectPortGuardReport(false).State; st != "reverted" {
		t.Fatalf("clock rollback pending must revert on load, got %q", st)
	}

	// 8. 损坏的状态文件 → fail-open（删表 + state=error/state_corrupt）
	dirCorrupt := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirCorrupt, "portguard.json"), []byte("{corrupt-json"), 0o600)
	rCorrupt := &scriptFakeNFTRunner{}
	mCorrupt := newTestPortGuardManager(t, dirCorrupt, rCorrupt, []int{22})
	defer mCorrupt.Close()
	_ = mCorrupt.LoadPortGuard()
	repC := mCorrupt.CollectPortGuardReport(false)
	if repC.State != "error" || repC.Reason != "state_corrupt" {
		t.Fatalf("expected state_corrupt on corrupt file, got %+v", repC)
	}
	if !strings.Contains(rCorrupt.lastScript(), "delete table inet zproxy_portguard") {
		t.Fatalf("expected fail-open delete table on corrupt file, got:\n%s", rCorrupt.lastScript())
	}
}

func TestPortGuardConfirmWhileSSHDStoppedAndSafetyGate(t *testing.T) {
	// 1. 开启 pending 时 sshd 在 22 端口；确认瞬间 sshd 停止（识别为空）→ 仍保留原 pinned 22 端口，不锁死 SSH！
	r := &scriptFakeNFTRunner{}
	m := newTestPortGuardManager(t, t.TempDir(), r, []int{22})
	defer m.Close()

	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{Revision: 1, Enabled: true, ConfirmSec: 30})
	if st := m.CollectPortGuardReport(false).State; st != "pending" {
		t.Fatalf("expected pending, got %q", st)
	}

	// 模拟 sshd 正在重启（/proc 扫不到任何 SSH 端口）
	m.pgScanner = &portguard.Scanner{
		ProcRoot:       t.TempDir(),
		SSHDConfigPath: filepath.Join(t.TempDir(), "none"),
		ProbeNFT:       func(context.Context) (bool, string, string) { return true, "", "" },
	}
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{Revision: 1, Enabled: true, Confirmed: true})
	rep := m.CollectPortGuardReport(false)
	if rep.State != "active" || len(rep.SSHPorts) != 1 || rep.SSHPorts[0] != 22 {
		t.Fatalf("confirm with stopped sshd must preserve pinned SSH port 22, got %+v", rep)
	}
	if !strings.Contains(r.lastScript(), "add element inet zproxy_portguard allow_tcp { 22 }") {
		t.Fatalf("expected nft allow_tcp to still contain 22, got:\n%s", r.lastScript())
	}

	// 2. 总闸验证：强行清空 PinnedSSHPorts → SyncPortGuardNFT 必须拒绝启用并删表报 ssh_unknown
	m.pgMu.Lock()
	m.pgDisk.PinnedSSHPorts = nil
	m.pgMu.Unlock()
	m.SyncPortGuardNFT(context.Background())
	repGate := m.CollectPortGuardReport(false)
	if repGate.State != "error" || repGate.Reason != "ssh_unknown" {
		t.Fatalf("safety gate should fail-open with ssh_unknown, got %+v", repGate)
	}
	if !strings.Contains(r.lastScript(), "delete table inet zproxy_portguard") {
		t.Fatalf("safety gate should delete nft table, got:\n%s", r.lastScript())
	}
}

func TestPortGuardStartupSSHScanFlushRebuildExtraPortsRetryAndLabels(t *testing.T) {
	// 1. 启动时（LoadPortGuard）自动合并停机期间新增的 SSH 端口 2222
	dir := t.TempDir()
	disk := portGuardDiskState{
		State:           "active",
		Revision:        2,
		ConfirmedConfig: &wire.PortGuardApply{Revision: 2, Enabled: true, Confirmed: true},
		PinnedSSHPorts:  []int{22},
	}
	raw, _ := json.Marshal(disk)
	_ = os.WriteFile(filepath.Join(dir, "portguard.json"), raw, 0o600)

	r := &scriptFakeNFTRunner{}
	m := newTestPortGuardManager(t, dir, r, []int{2222})
	defer m.Close()
	if err := m.LoadPortGuard(); err != nil {
		t.Fatalf("LoadPortGuard: %v", err)
	}
	m.SyncPortGuardNFT(context.Background())
	if !strings.Contains(r.lastScript(), "22, 2222") {
		t.Fatalf("startup LoadPortGuard must union new SSH port 2222 before building table:\n%s", r.lastScript())
	}

	// 2. Apply 期间 pgExtraTCP/UDP 存入 Manager，并发 SyncPortGuardNFT 不会抹掉预放行端口
	m.setPortGuardExtraPorts([]int{19888}, []int{19889})
	m.SyncPortGuardNFT(context.Background())
	if !strings.Contains(r.lastScript(), "19888") || !strings.Contains(r.lastScript(), "19889") {
		t.Fatalf("concurrent Sync must preserve Manager pgExtra ports:\n%s", r.lastScript())
	}
	m.clearPortGuardExtraPorts()

	// 3. RenewLease 失败（模拟外部 nft flush ruleset）→ tick 立即全量重建恢复表
	r.mu.Lock()
	r.failN = 2 // 第 1 次 RenewLease 失败，第 2 次增量 update 失败，第 3 次全量建表成功
	r.failErr = os.ErrNotExist
	r.mu.Unlock()
	m.pgLastLeaseUnix.Store(time.Now().Add(-10 * time.Second).Unix())
	callsBefore := r.count()
	lastScan := time.Now()
	m.portGuardTick(&lastScan)
	if r.count() < callsBefore+3 || !strings.Contains(r.lastScript(), "add table inet zproxy_portguard") {
		t.Fatalf("expected failed RenewLease to trigger full rebuild, calls=%d last=\n%s", r.count()-callsBefore, r.lastScript())
	}

	// 4. 端口范围转发（展开的多条 ForwardSpec）+ SS2022 chacha20 每用户端口 + Hysteria2 跳跃端口 + Allowed Label
	chachaSettings, _ := json.Marshal(wire.SS2022Settings{Method: "2022-blake3-chacha20-poly1305", UDP: true})
	hy2Settings, _ := json.Marshal(wire.Hysteria2Settings{PortHopStart: 21000, PortHopEnd: 21002})
	m.mu.Lock()
	m.inbounds["ss-chacha"] = &managedInbound{
		spec: wire.InboundSpec{
			Tag: "ss-chacha", Protocol: wire.ProtoSS2022, Settings: chachaSettings,
			Users: []wire.UserCred{{ID: 1, Port: 31001}, {ID: 2, Port: 31002}},
		},
		inbound: &nopInbound{tag: "ss-chacha"},
	}
	m.inbounds["hy2-hop"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "hy2-hop", Protocol: wire.ProtoHysteria2, Port: 443, Settings: hy2Settings},
		inbound: &nopInbound{tag: "hy2-hop"},
	}
	m.mu.Unlock()
	// 验证 collectDesiredZProxyPorts 覆盖端口范围转发与 chacha20/hy2
	wantTCP, wantUDP := collectDesiredZProxyPorts(wire.ConfigApply{
		Forwards: []wire.ForwardSpec{
			{Tag: "fwd-range-1", Port: 40001, Network: "tcp+udp"},
			{Tag: "fwd-range-2", Port: 40002, Network: "tcp+udp"},
		},
	})
	if len(wantTCP) != 2 || len(wantUDP) != 2 {
		t.Fatalf("expected 2 tcp + 2 udp ports from range forwards, got tcp=%v udp=%v", wantTCP, wantUDP)
	}
	rep := m.CollectPortGuardReport(false)
	foundChacha, foundHy2Hop := false, false
	for _, a := range rep.Allowed {
		if a.Port == 31001 && a.Label == "ss-chacha" {
			foundChacha = true
		}
		if a.Port == 21000 && a.End == 21002 && strings.Contains(a.Label, "hy2-hop") {
			foundHy2Hop = true
		}
	}
	if !foundChacha || !foundHy2Hop {
		t.Fatalf("expected labeled chacha20 and hy2 port-hop in Allowed, got %+v", rep.Allowed)
	}

	// 5. Sync 失败且首次 ForceDelete 也失败 → pgNeedDeleteRetry 置位，tick 持续重试直到删除成功
	r.mu.Lock()
	r.failN = 3 // Sync 增量失败 + Sync 全量失败 + 首次 ForceDelete 失败
	r.failErr = os.ErrDeadlineExceeded
	r.mu.Unlock()
	m.SyncPortGuardNFT(context.Background())
	if !m.pgNeedDeleteRetry.Load() {
		t.Fatalf("expected pgNeedDeleteRetry=true when fail-open ForceDelete also fails")
	}
	m.portGuardTick(&lastScan)
	if m.pgNeedDeleteRetry.Load() {
		t.Fatalf("expected tick retry to clear pgNeedDeleteRetry once ForceDelete succeeds")
	}
}

// TestPortGuardOffLocalConcurrentSyncNeverRebuildsTable 验证：
// 写入 portguard.off 标记后（即便 portGuardTick 尚未运行），并发的 SyncPortGuardNFT
// 会立即消费 off_local 标记并删表，绝不会用旧内存状态把表重建回来。
func TestPortGuardOffLocalConcurrentSyncNeverRebuildsTable(t *testing.T) {
	dataDir := t.TempDir()
	r := &scriptFakeNFTRunner{}
	m := newTestPortGuardManager(t, dataDir, r, []int{22})
	defer m.Close()

	// 先启用并确认端口防护
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{Revision: 1, Enabled: true, ConfirmSec: 30})
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{Revision: 1, Enabled: true, Confirmed: true})
	if st := m.CollectPortGuardReport(false).State; st != "active" {
		t.Fatalf("expected active before off_local, got %q", st)
	}

	// 记录写入 off_local 前的脚本数，随后立刻并发执行 SyncPortGuardNFT + portGuardTick
	r.mu.Lock()
	beforeCount := len(r.scripts)
	r.mu.Unlock()

	if err := WritePortGuardOffLocal(dataDir); err != nil {
		t.Fatalf("WritePortGuardOffLocal: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.SyncPortGuardNFT(context.Background())
		}()
	}
	wg.Wait()

	if rep := m.CollectPortGuardReport(false); rep.State != "off_local" {
		t.Fatalf("expected state=off_local, got %+v", rep)
	}
	if m.portGuardNFT.Active() {
		t.Fatalf("expected portGuardNFT to be inactive after off_local")
	}

	r.mu.Lock()
	afterScripts := append([]string(nil), r.scripts[beforeCount:]...)
	r.mu.Unlock()

	sawDelete := false
	for _, sc := range afterScripts {
		// 幂等删表脚本形如 "add table inet zproxy_portguard\ndelete table inet zproxy_portguard\n"，
		// 重建表脚本才会包含 "add chain inet zproxy_portguard"。
		if strings.Contains(sc, "add chain inet zproxy_portguard") {
			t.Fatalf("concurrent SyncPortGuardNFT rebuilt table after off_local:\n%s", sc)
		}
		if strings.Contains(sc, "delete table inet zproxy_portguard") {
			sawDelete = true
		}
	}
	if !sawDelete {
		t.Fatalf("expected delete table script after off_local, got scripts: %v", afterScripts)
	}
}
