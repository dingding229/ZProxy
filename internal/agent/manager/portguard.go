package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/portguard"
	"zproxy/internal/core/proto/socks5"
	"zproxy/internal/wire"
)

const (
	defaultPortGuardConfirmSec = 120
	portGuardSSHRescanInterval = 60 * time.Second
	portGuardNFTSyncTimeout    = 5 * time.Second
)

type portGuardDiskState struct {
	State             string               `json:"state"`
	Revision          int64                `json:"revision"`
	Reason            string               `json:"reason,omitempty"`
	PendingConfig     *wire.PortGuardApply `json:"pending_config,omitempty"`
	PendingDeadline   int64                `json:"pending_deadline,omitempty"`
	PendingConfirmSec int                  `json:"pending_confirm_sec,omitempty"`
	ConfirmedConfig   *wire.PortGuardApply `json:"confirmed_config,omitempty"`
	PinnedSSHPorts    []int                `json:"pinned_ssh_ports,omitempty"`
}

func resolvePortGuardLeaseDuration() time.Duration {
	for _, key := range []string{"ZPROXY_PORTGUARD_LEASE_SEC", "ZPROXY_IPBLOCK_LEASE_SEC"} {
		if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
			if sec, err := strconv.Atoi(raw); err == nil && sec >= 3 {
				return time.Duration(sec) * time.Second
			}
		}
	}
	return nft.DefaultPortGuardLease
}

func portGuardStatePath(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, "portguard.json")
}

func portGuardOffMarkerPath(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, "portguard.off")
}

// portGuardSafeOffMarkerPath 是 M27 独立安全标记路径：当关闭或放宽策略写 portguard.json 失败时写入，
// 确保重启后绝不重新加载磁盘上更严格的旧策略。
func portGuardSafeOffMarkerPath(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, "portguard.safe-off")
}

type portGuardSafeOffMarker struct {
	Revision int64  `json:"revision"`
	Reason   string `json:"reason"`
	Time     int64  `json:"time"`
}

func (m *Manager) runtimeSafeOffMarkerPath() string {
	if m.pgRuntimeSafeOffPath != "" {
		return m.pgRuntimeSafeOffPath
	}
	return "/run/zproxy-agent/portguard.safe-off"
}

func writeMarkerFile(p string, b []byte) error {
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(p, b, 0o600); err != nil {
		return os.WriteFile(p, b, 0o600)
	}
	return nil
}

// writeSafeOffMarkerLocked 将独立安全标记写入 dataDir 与运行期 tmpfs（/run/zproxy-agent/portguard.safe-off）。
// 返回 (dataErr, runtimeErr)：调用方须检查错误并在日志与 persist_error 中明确上报（B-04）。
func (m *Manager) writeSafeOffMarkerLocked(rev int64, reason string) (dataErr, runtimeErr error) {
	b, err := json.MarshalIndent(portGuardSafeOffMarker{
		Revision: rev,
		Reason:   reason,
		Time:     time.Now().Unix(),
	}, "", "  ")
	if err != nil {
		return err, err
	}
	if p := portGuardSafeOffMarkerPath(m.dataDir); p != "" {
		dataErr = writeMarkerFile(p, b)
	}
	if rp := m.runtimeSafeOffMarkerPath(); rp != "" {
		runtimeErr = writeMarkerFile(rp, b)
	}
	return dataErr, runtimeErr
}

func (m *Manager) clearSafeOffMarkerLocked() {
	if p := portGuardSafeOffMarkerPath(m.dataDir); p != "" {
		_ = os.Remove(p)
	}
	if rp := m.runtimeSafeOffMarkerPath(); rp != "" {
		_ = os.Remove(rp)
	}
}

func (m *Manager) readSafeOffMarkerLocked() (portGuardSafeOffMarker, bool) {
	var best portGuardSafeOffMarker
	found := false
	for _, p := range []string{portGuardSafeOffMarkerPath(m.dataDir), m.runtimeSafeOffMarkerPath()} {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var mk portGuardSafeOffMarker
		_ = json.Unmarshal(raw, &mk)
		if !found || mk.Revision > best.Revision {
			best = mk
			found = true
		}
	}
	return best, found
}

type portGuardOffMarker struct {
	Revision int64 `json:"revision"`
	Time     int64 `json:"time"`
}

// WritePortGuardOffLocal 由 `zproxy-agent -portguard-off` 调用：写入独立标记文件 portguard.off，
// 避免与运行中 Agent 写 portguard.json 发生竞态覆盖；Agent 消费标记后持久化 off_local 并删表。
func WritePortGuardOffLocal(dataDir string) error {
	markerPath := portGuardOffMarkerPath(dataDir)
	if markerPath == "" {
		return errors.New("portguard: empty data_dir")
	}
	var rev int64
	if raw, err := os.ReadFile(portGuardStatePath(dataDir)); err == nil {
		var cur portGuardDiskState
		if json.Unmarshal(raw, &cur) == nil && cur.Revision > rev {
			rev = cur.Revision
		}
	}
	if raw, err := os.ReadFile(markerPath); err == nil {
		var prev portGuardOffMarker
		if json.Unmarshal(raw, &prev) == nil && prev.Revision > rev {
			rev = prev.Revision
		}
	}
	b, err := json.MarshalIndent(portGuardOffMarker{
		Revision: rev,
		Time:     time.Now().Unix(),
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(markerPath, b, 0o600)
}

func (m *Manager) setPortGuardExtraPorts(tcpPorts, udpPorts []int) {
	m.pgMu.Lock()
	m.pgExtraTCP = append([]int(nil), tcpPorts...)
	m.pgExtraUDP = append([]int(nil), udpPorts...)
	m.pgMu.Unlock()
}

func (m *Manager) clearPortGuardExtraPorts() {
	m.pgMu.Lock()
	m.pgExtraTCP = nil
	m.pgExtraUDP = nil
	m.pgMu.Unlock()
}

// consumeOffLocalMarkerLocked 检查是否存在独立的 portguard.off 标记文件；
// 若存在则将内存与持久化状态切为 off_local 并删除标记文件（必须在持有 pgMu 时调用）。
func (m *Manager) consumeOffLocalMarkerLocked() bool {
	markerPath := portGuardOffMarkerPath(m.dataDir)
	if markerPath == "" {
		return false
	}
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		return false
	}
	var mk portGuardOffMarker
	_ = json.Unmarshal(raw, &mk)
	rev := m.pgDisk.Revision
	if mk.Revision > rev {
		rev = mk.Revision
	}
	m.pgHasDiskRecord = true
	m.pgDisk = portGuardDiskState{
		State:    "off_local",
		Revision: rev,
		Reason:   "local_cli",
	}
	m.pgMonoDeadline = time.Time{}
	// 先持久化 off_local 到 portguard.json，再删标记文件，防止崩溃丢标记
	if err := m.writePortGuardStateFileLocked(); err == nil {
		_ = os.Remove(markerPath)
	}
	return true
}

// forceDeletePortGuardWithRetry 在 pgSyncMu 下使用全新超时上下文强制删表；若失败置位 pgNeedDeleteRetry 供 tick 持续重试。
func (m *Manager) forceDeletePortGuardWithRetry() {
	if m.portGuardNFT == nil {
		return
	}
	m.pgSyncMu.Lock()
	defer m.pgSyncMu.Unlock()
	defer m.syncSocks5FallbackPolicy()
	delCtx, cancel := context.WithTimeout(context.Background(), portGuardNFTSyncTimeout)
	err := m.portGuardNFT.ForceDelete(delCtx)
	cancel()
	if err != nil && !errors.Is(err, nft.ErrUnavailable) && !errors.Is(err, nft.ErrNoPermission) {
		m.pgNeedDeleteRetry.Store(true)
		m.log.Warn("portguard fail-open ForceDelete failed; will retry every 1s until deleted", "err", err)
		m.ensurePortGuardLoop()
		return
	}
	m.pgNeedDeleteRetry.Store(false)
	m.pgLastLeaseUnix.Store(0)
}

// SetOnPortGuardStateChange 注册端口防护状态变化回调，用于立即上报 port_guard.report。
func (m *Manager) SetOnPortGuardStateChange(fn func()) {
	m.pgMu.Lock()
	m.onPortGuardStateChange = fn
	m.pgMu.Unlock()
}

func (m *Manager) notifyPortGuardStateChange() {
	m.pgMu.Lock()
	fn := m.onPortGuardStateChange
	m.pgMu.Unlock()
	if fn != nil {
		go fn()
	}
}

// ScanPortGuard 扫描节点对外监听端口、SSH 端口与 nftables/conntrack 可用性（纯只读）。
// ZProxyListeningPorts 返回当前 Manager 管理的 ZProxy TCP/UDP 监听端口集合（含 Snell / 转发）。
func (m *Manager) ZProxyListeningPorts() (map[int]bool, map[int]bool) {
	tcpSlice, udpSlice := m.collectAllZProxyPortsForPortGuard()
	zTCP := make(map[int]bool, len(tcpSlice))
	for _, p := range tcpSlice {
		zTCP[p] = true
	}
	zUDP := make(map[int]bool, len(udpSlice))
	for _, p := range udpSlice {
		zUDP[p] = true
	}
	return zTCP, zUDP
}

func (m *Manager) ScanPortGuard(ctx context.Context) wire.PortGuardScanResp {
	tcpSlice, udpSlice := m.collectAllZProxyPortsForPortGuard()
	zTCP := make(map[int]bool, len(tcpSlice))
	for _, p := range tcpSlice {
		zTCP[p] = true
	}
	zUDP := make(map[int]bool, len(udpSlice))
	for _, p := range udpSlice {
		zUDP[p] = true
	}
	sc := m.pgScanner
	if sc == nil {
		sc = portguard.DefaultScanner()
	}
	return sc.Scan(ctx, zTCP, zUDP)
}

// LoadPortGuard 启动监听前加载 <dataDir>/portguard.json（并优先消费 portguard.off 标记）：
// - 存在 portguard.off → 立即转 off_local 并删表；
// - 文件不存在 → off；
// - 文件损坏 → fail-open（删表并报 state_corrupt）；
// - pending 已过期或时钟回拨（剩余时间 > confirm_sec）→ 立即恢复上一份已确认配置或关闭（reverted）；
// - active / pending 未过期 → 启动首次建表前先识别一次 SSH 端口并入 pinned，防止停机期间改过 SSH 端口被锁。
func (m *Manager) LoadPortGuard() error {
	defer m.ensurePortGuardLoop()
	p := portGuardStatePath(m.dataDir)
	if p == "" {
		return nil
	}
	m.pgMu.Lock()
	if m.consumeOffLocalMarkerLocked() {
		m.pgMu.Unlock()
		m.forceDeletePortGuardWithRetry()
		return nil
	}
	m.pgMu.Unlock()

	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		m.failOpenPortGuard("state_corrupt", fmt.Sprintf("read portguard.json: %v", err), 0)
		return err
	}
	var disk portGuardDiskState
	if err := json.Unmarshal(raw, &disk); err != nil {
		m.log.Warn("corrupt portguard.json detected; failing open and removing nft table", "err", err)
		m.failOpenPortGuard("state_corrupt", fmt.Sprintf("decode portguard.json: %v", err), 0)
		return err
	}

	// M27：若存在独立安全标记 portguard.safe-off 且其版本 >= 磁盘 portguard.json（或标记版本号为 0），
	// 说明上次关闭/放宽未能持久化到 portguard.json，重启后必须保持关闭（fail-open），绝不复活旧严格策略。
	m.pgMu.Lock()
	if mk, hasSafeOff := m.readSafeOffMarkerLocked(); hasSafeOff && (mk.Revision == 0 || mk.Revision >= disk.Revision) {
		rev := disk.Revision
		if mk.Revision > rev {
			rev = mk.Revision
		}
		m.pgHasDiskRecord = true
		m.pgPersistedState = disk.State
		m.pgPersistError = mk.Reason
		m.pgDisk = portGuardDiskState{
			State:    "off",
			Revision: rev,
			Reason:   mk.Reason,
		}
		m.pgMonoDeadline = time.Time{}
		if err := m.writePortGuardStateFileLocked(); err == nil {
			m.clearSafeOffMarkerLocked()
			m.pgPersistedState = "off"
			m.pgPersistError = ""
		}
		m.pgMu.Unlock()
		m.forceDeletePortGuardWithRetry()
		return nil
	}
	m.pgMu.Unlock()

	// 启动首次建表前先识别一次 SSH 端口，防止 Agent 停机期间改过 SSH 端口
	startupSSH := m.detectSSHPorts()

	m.pgMu.Lock()
	m.pgHasDiskRecord = true
	m.pgDisk = disk
	m.pgPersistedState = disk.State
	m.pgPersistError = ""

	switch disk.State {
	case "pending":
		confirmSec := disk.PendingConfirmSec
		if confirmSec <= 0 {
			confirmSec = defaultPortGuardConfirmSec
		}
		rem := disk.PendingDeadline - time.Now().Unix()
		if rem <= 0 || rem > int64(confirmSec) {
			// 已过期或检测到系统时间回拨（剩余 > confirm_sec），立即恢复
			m.log.Warn("persisted portguard pending expired or clock jumped; reverting",
				"revision", disk.Revision, "remaining_sec", rem, "confirm_sec", confirmSec)
			m.revertPendingLocked("confirm_timeout")
			shouldDeleteNow := m.pgDisk.ConfirmedConfig == nil || !m.pgDisk.ConfirmedConfig.Enabled
			if len(startupSSH) > 0 && !shouldDeleteNow {
				m.pgDisk.PinnedSSHPorts = unionInts(m.pgDisk.PinnedSSHPorts, startupSSH)
				_ = m.savePortGuardLocked()
			}
			m.pgMu.Unlock()
			// 若回滚到启用态，延迟到 LoadApplied 之后由启动流程统一建表，避免先于业务入站建表误拦代理端口
			if shouldDeleteNow {
				m.SyncPortGuardNFT(context.Background())
			}
			return nil
		}
		if len(startupSSH) > 0 {
			m.pgDisk.PinnedSSHPorts = unionInts(m.pgDisk.PinnedSSHPorts, startupSSH)
			_ = m.savePortGuardLocked()
		}
		m.pgMonoDeadline = time.Now().Add(time.Duration(rem) * time.Second)
		m.pgMu.Unlock()
		return nil
	case "active":
		if len(startupSSH) > 0 {
			merged := unionInts(m.pgDisk.PinnedSSHPorts, startupSSH)
			if len(merged) > len(m.pgDisk.PinnedSSHPorts) {
				m.pgDisk.PinnedSSHPorts = merged
				_ = m.savePortGuardLocked()
			}
		}
		m.pgMu.Unlock()
		return nil
	case "reverted":
		if len(startupSSH) > 0 && m.pgDisk.ConfirmedConfig != nil && m.pgDisk.ConfirmedConfig.Enabled {
			merged := unionInts(m.pgDisk.PinnedSSHPorts, startupSSH)
			if len(merged) > len(m.pgDisk.PinnedSSHPorts) {
				m.pgDisk.PinnedSSHPorts = merged
				_ = m.savePortGuardLocked()
			}
		}
		m.pgMu.Unlock()
		return nil
	default:
		// off / off_local / error
		m.pgMu.Unlock()
		return nil
	}
}

// ApplyPortGuard 处理主控下发的 port_guard.apply，严格遵守第 3 节防锁死状态机。
func (m *Manager) ApplyPortGuard(_ context.Context, apply wire.PortGuardApply) {
	defer m.ensurePortGuardLoop()
	m.pgMu.Lock()
	// 0. 若存在未消费的本机急救标记，先消费为 off_local
	if m.consumeOffLocalMarkerLocked() {
		m.pgMu.Unlock()
		m.forceDeletePortGuardWithRetry()
		m.notifyPortGuardStateChange()
		return
	}

	// 1. revision 小于本地（或本地已有正 revision 但收到 <=0）→ 忽略
	if (apply.Revision > 0 && apply.Revision < m.pgDisk.Revision) || (m.pgDisk.Revision > 0 && apply.Revision <= 0) {
		curRev := m.pgDisk.Revision
		m.pgMu.Unlock()
		m.log.Debug("ignoring stale port_guard.apply revision", "revision", apply.Revision, "current", curRev)
		m.notifyPortGuardStateChange()
		return
	}

	// 2. off_local 只有更大 revision 才能解除
	if m.pgDisk.State == "off_local" && apply.Revision <= m.pgDisk.Revision {
		m.pgMu.Unlock()
		m.notifyPortGuardStateChange()
		return
	}

	// 3. 已 reverted 且主控仍发同一 revision（无论 confirmed 与否）→ 忽略并原样上报
	if m.pgDisk.State == "reverted" && apply.Revision == m.pgDisk.Revision {
		m.pgMu.Unlock()
		m.notifyPortGuardStateChange()
		return
	}

	// 3b. 同 revision 的 pending 重复下发（Confirmed=false）→ 幂等忽略，不重置倒计时
	if m.pgDisk.State == "pending" && !apply.Confirmed && apply.Revision == m.pgDisk.Revision {
		m.pgMu.Unlock()
		m.notifyPortGuardStateChange()
		return
	}

	// 4. 关闭请求（纯放宽）：直接关闭，不进 pending
	if !apply.Enabled {
		cp := clonePortGuardApply(apply)
		m.pgHasDiskRecord = true
		m.pgDisk = portGuardDiskState{
			State:           "off",
			Revision:        apply.Revision,
			ConfirmedConfig: &cp,
		}
		m.pgMonoDeadline = time.Time{}
		if err := m.savePortGuardLocked(); err != nil {
			// M27 / B-04：关闭持久化失败 → 写入 dataDir 与 /run 安全标记；
			// 若标记写失败绝不忽略，两个标记均失败时明确记录「重启后会恢复为启用」并上报 persist_error。
			m.log.Error("persist disabled portguard state failed; writing safe-off markers", "err", err)
			errMsg := fmt.Sprintf("persist_failed: %v", err)
			dataErr, runErr := m.writeSafeOffMarkerLocked(apply.Revision, "disable_persist_failed")
			if dataErr != nil && runErr != nil {
				m.log.Error("both dataDir and /run safe-off markers failed to write; 重启后会恢复为启用",
					"data_err", dataErr, "run_err", runErr)
				errMsg = fmt.Sprintf("%s; safe_off_marker_failed (重启后会恢复为启用): data=%v, run=%v", errMsg, dataErr, runErr)
			} else if dataErr != nil {
				m.log.Error("dataDir safe-off marker write failed (/run tmpfs marker written for same-boot restarts; 机器重启后会恢复为启用)",
					"data_err", dataErr)
				errMsg = fmt.Sprintf("%s; data_safe_off_failed (机器重启后会恢复为启用): %v", errMsg, dataErr)
			} else if runErr != nil {
				m.log.Warn("runtime /run safe-off marker write failed (dataDir marker succeeded)", "run_err", runErr)
			}
			m.pgPersistError = truncateErr(errMsg)
			m.pgDisk.State = "error"
			m.pgDisk.Reason = m.pgPersistError
		}
		m.pgMu.Unlock()
		m.SyncPortGuardNFT(context.Background())
		m.notifyPortGuardStateChange()
		return
	}

	// 5. 已确认且 revision + 内容相同 → 幂等
	if apply.Confirmed && m.pgDisk.State == "active" && m.pgDisk.Revision == apply.Revision &&
		m.pgDisk.ConfirmedConfig != nil && samePortGuardConfig(*m.pgDisk.ConfirmedConfig, apply) {
		m.pgMu.Unlock()
		return
	}

	// 6. 确认请求（confirmed=true 且与当前 pending revision 相同）
	if apply.Confirmed && m.pgDisk.State == "pending" && m.pgDisk.Revision == apply.Revision {
		now := time.Now()
		if (!m.pgMonoDeadline.IsZero() && !now.Before(m.pgMonoDeadline)) ||
			(m.pgDisk.PendingDeadline > 0 && now.Unix() >= m.pgDisk.PendingDeadline) {
			// 已超时，先回滚再忽略确认
			m.revertPendingLocked("confirm_timeout")
			m.pgMu.Unlock()
			m.SyncPortGuardNFT(context.Background())
			m.notifyPortGuardStateChange()
			return
		}
		cfg := m.pgDisk.PendingConfig
		if cfg == nil {
			cp := clonePortGuardApply(apply)
			cfg = &cp
		}
		cfg.Confirmed = true
		// 仅当本次 SSH 识别非空时才允许收窄旧 pinned；识别为空（如 sshd 正在重启或 /proc 读取失败）必须保留原 pinned，防锁死 SSH！
		detectedSSH := m.detectSSHPorts()
		var pinned []int
		if len(detectedSSH) > 0 {
			pinned = unionInts(detectedSSH, cfg.SSHPorts)
		} else {
			pinned = unionInts(m.pgDisk.PinnedSSHPorts, cfg.SSHPorts)
		}
		m.pgDisk.State = "active"
		m.pgDisk.Reason = ""
		m.pgDisk.ConfirmedConfig = cfg
		m.pgDisk.PendingConfig = nil
		m.pgDisk.PendingDeadline = 0
		m.pgDisk.PendingConfirmSec = 0
		m.pgDisk.PinnedSSHPorts = pinned
		m.pgMonoDeadline = time.Time{}
		m.pgHasDiskRecord = true
		if err := m.savePortGuardLocked(); err != nil {
			// M27：确认持久化失败不得报完整成功；记 error 并保留内核当前状态差异信息
			m.log.Error("persist confirmed portguard state failed", "err", err)
			m.pgPersistError = truncateErr(fmt.Sprintf("persist_failed: %v", err))
			m.pgDisk.State = "error"
			m.pgDisk.Reason = m.pgPersistError
		}
		m.pgMu.Unlock()
		m.SyncPortGuardNFT(context.Background())
		m.notifyPortGuardStateChange()
		return
	}

	// 7. 其余开启/更新情形：先识别 SSH 端口，识别不到且未手动填写 → 拒绝开启并报 ssh_unknown
	detectedSSH := m.detectSSHPorts()
	sshUnion := unionInts(detectedSSH, apply.SSHPorts)
	if m.pgDisk.State == "active" || m.pgDisk.State == "pending" {
		sshUnion = unionInts(sshUnion, m.pgDisk.PinnedSSHPorts)
	}
	if len(sshUnion) == 0 {
		// 先更新内存状态再在 pgSyncMu 下删表，防止并发 Sync 重新建表
		m.pgDisk.State = "error"
		m.pgDisk.Revision = apply.Revision
		m.pgDisk.Reason = "ssh_unknown"
		m.pgDisk.PendingConfig = nil
		m.pgDisk.PendingDeadline = 0
		m.pgMonoDeadline = time.Time{}
		_ = m.savePortGuardLocked()
		m.pgMu.Unlock()
		m.forceDeletePortGuardWithRetry()
		m.notifyPortGuardStateChange()
		return
	}

	// 判断是否纯放宽（已处于 active 且新配置是当前已确认配置的纯超集；或无本地记录的重装场景强制走 pending）
	pureRelax := m.pgHasDiskRecord && m.pgDisk.State == "active" &&
		m.pgDisk.ConfirmedConfig != nil &&
		isPureRelaxation(m.pgDisk.ConfirmedConfig, &apply, detectedSSH)

	// 若主控通过 POST /rollback 下发了更大 revision + confirmed=true，且目标是恢复上一份已确认配置，也属放宽/恢复直接生效
	if !pureRelax && apply.Confirmed && m.pgHasDiskRecord && m.pgDisk.State == "pending" &&
		apply.Revision > m.pgDisk.Revision && m.pgDisk.ConfirmedConfig != nil &&
		samePortGuardConfig(*m.pgDisk.ConfirmedConfig, apply) {
		pureRelax = true
	}

	cp := clonePortGuardApply(apply)
	if pureRelax {
		cp.Confirmed = true
		m.pgHasDiskRecord = true
		m.pgDisk.State = "active"
		m.pgDisk.Revision = apply.Revision
		m.pgDisk.Reason = ""
		m.pgDisk.ConfirmedConfig = &cp
		m.pgDisk.PendingConfig = nil
		m.pgDisk.PendingDeadline = 0
		m.pgDisk.PendingConfirmSec = 0
		m.pgDisk.PinnedSSHPorts = sshUnion
		m.pgMonoDeadline = time.Time{}
		if err := m.savePortGuardLocked(); err != nil {
			// M27 / B-04：放宽持久化失败 → 写入 dataDir 与 /run 安全标记；标记写失败同样必须明确上报。
			m.log.Error("persist relaxed portguard state failed; writing safe-off markers", "err", err)
			errMsg := fmt.Sprintf("persist_failed: %v", err)
			dataErr, runErr := m.writeSafeOffMarkerLocked(apply.Revision, "relax_persist_failed")
			if dataErr != nil && runErr != nil {
				m.log.Error("both dataDir and /run safe-off markers failed to write; 重启后会恢复为启用",
					"data_err", dataErr, "run_err", runErr)
				errMsg = fmt.Sprintf("%s; safe_off_marker_failed (重启后会恢复为启用): data=%v, run=%v", errMsg, dataErr, runErr)
			} else if dataErr != nil {
				m.log.Error("dataDir safe-off marker write failed (/run tmpfs marker written for same-boot restarts; 机器重启后会恢复为启用)",
					"data_err", dataErr)
				errMsg = fmt.Sprintf("%s; data_safe_off_failed (机器重启后会恢复为启用): %v", errMsg, dataErr)
			} else if runErr != nil {
				m.log.Warn("runtime /run safe-off marker write failed (dataDir marker succeeded)", "run_err", runErr)
			}
			m.pgPersistError = truncateErr(errMsg)
			m.pgDisk.State = "error"
			m.pgDisk.Reason = m.pgPersistError
		}
		m.pgMu.Unlock()
		m.SyncPortGuardNFT(context.Background())
		m.notifyPortGuardStateChange()
		return
	}

	// 进入 pending：先原子落盘（含墙钟截止时间 + fsync），再应用 nft 规则
	confirmSec := apply.ConfirmSec
	if confirmSec <= 0 {
		confirmSec = defaultPortGuardConfirmSec
	}
	now := time.Now()
	m.pgHasDiskRecord = true
	m.pgDisk.State = "pending"
	m.pgDisk.Revision = apply.Revision
	m.pgDisk.Reason = ""
	m.pgDisk.PendingConfig = &cp
	m.pgDisk.PendingDeadline = now.Unix() + int64(confirmSec)
	m.pgDisk.PendingConfirmSec = confirmSec
	m.pgDisk.PinnedSSHPorts = sshUnion
	m.pgMonoDeadline = now.Add(time.Duration(confirmSec) * time.Second)
	if err := m.savePortGuardLocked(); err != nil {
		m.log.Warn("persist pending portguard state failed; aborting apply (fail-open)", "err", err)
		m.pgDisk.State = "error"
		m.pgDisk.Reason = truncateErr("persist_failed: " + err.Error())
		m.pgDisk.PendingConfig = nil
		m.pgDisk.PendingDeadline = 0
		m.pgMonoDeadline = time.Time{}
		m.pgMu.Unlock()
		m.forceDeletePortGuardWithRetry()
		m.notifyPortGuardStateChange()
		return
	}
	m.pgMu.Unlock()

	m.SyncPortGuardNFT(context.Background())
	m.notifyPortGuardStateChange()
}

func (m *Manager) revertPendingLocked(reason string) {
	m.pgDisk.PendingConfig = nil
	m.pgDisk.PendingDeadline = 0
	m.pgDisk.PendingConfirmSec = 0
	m.pgMonoDeadline = time.Time{}
	m.pgDisk.State = "reverted"
	m.pgDisk.Reason = reason
	if m.pgDisk.ConfirmedConfig != nil && m.pgDisk.ConfirmedConfig.Enabled {
		// 仅当本次 SSH 识别非空时才更新 pinned；识别为空时保留原 pinned，防回滚瞬间丢掉 SSH 放行
		detectedSSH := m.detectSSHPorts()
		if len(detectedSSH) > 0 {
			m.pgDisk.PinnedSSHPorts = unionInts(detectedSSH, m.pgDisk.ConfirmedConfig.SSHPorts)
		} else {
			m.pgDisk.PinnedSSHPorts = unionInts(m.pgDisk.PinnedSSHPorts, m.pgDisk.ConfirmedConfig.SSHPorts)
		}
	}
	_ = m.savePortGuardLocked()
}

func (m *Manager) failOpenPortGuard(reason, errDetail string, rev int64) {
	// 先切状态再在 pgSyncMu 下删表，避免并发 Sync 重新建表
	m.pgMu.Lock()
	if rev > 0 {
		m.pgDisk.Revision = rev
	}
	m.pgDisk.State = "error"
	m.pgDisk.Reason = truncateErr(reason)
	m.pgDisk.PendingConfig = nil
	m.pgDisk.PendingDeadline = 0
	m.pgMonoDeadline = time.Time{}
	m.pgMu.Unlock()

	m.forceDeletePortGuardWithRetry()
	m.log.Warn("portguard fail-open (table removed)", "reason", reason, "detail", errDetail)
	m.notifyPortGuardStateChange()
}

func (m *Manager) savePortGuardLocked() error {
	// 写状态文件前先检查是否存在 CLI 刚写的独立 portguard.off 标记，保证 off_local 永不被覆盖
	if m.pgDisk.State != "off_local" {
		if m.consumeOffLocalMarkerLocked() {
			return nil
		}
	}
	if err := m.writePortGuardStateFileLocked(); err != nil {
		return err
	}
	m.pgPersistedState = m.pgDisk.State
	m.pgPersistError = ""
	m.clearSafeOffMarkerLocked()
	return nil
}

func (m *Manager) writePortGuardStateFileLocked() error {
	p := portGuardStatePath(m.dataDir)
	if p == "" {
		return nil
	}
	b, err := json.MarshalIndent(m.pgDisk, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(p, b, 0o600)
}

func (m *Manager) detectSSHPorts() []int {
	sc := m.pgScanner
	if sc == nil {
		sc = portguard.DefaultScanner()
	}
	return sc.DetectSSHPorts()
}

// syncSocks5FallbackPolicy 同步 PortGuard 激活态到所有运行中的 SOCKS5 入站，
// 保证 PortGuard 开启且未配置 udp_fallback_port 范围时拒绝歧义关联（不返回被 PortGuard 拦截的内核 :0 端口）。
func (m *Manager) syncSocks5FallbackPolicy() {
	active := m.portGuardNFT != nil && m.portGuardNFT.Active()
	m.mu.Lock()
	for _, cur := range m.inbounds {
		if s5, ok := cur.inbound.(interface{ SetRequireAllowedFallbackRange(bool) }); ok {
			s5.SetRequireAllowedFallbackRange(active)
		}
	}
	m.mu.Unlock()
}

// SyncPortGuardNFT 将当前生效端口防护策略与全部 ZProxy 监听端口同步到 inet zproxy_portguard。
func (m *Manager) SyncPortGuardNFT(ctx context.Context) {
	m.SyncPortGuardNFTWithExtra(ctx, nil, nil)
}

// SetTempRelayProbePort 在端口防护已生效时临时放行或撤回一个中转探测随机 TCP 端口（仅内存态，不写盘、不改版本号）。
func (m *Manager) SetTempRelayProbePort(ctx context.Context, port int) {
	if m == nil || m.portGuardNFT == nil {
		return
	}
	if port < 0 || port > 65535 {
		port = 0
	}
	m.pgMu.Lock()
	prev := m.pgTempRelayProbeTCP
	m.pgTempRelayProbeTCP = port
	needSync := (prev != port) && (m.pgDisk.State == "active" || m.pgDisk.State == "pending")
	m.pgMu.Unlock()
	if needSync {
		m.SyncPortGuardNFT(ctx)
	}
}

// SyncPortGuardNFTWithExtra 在当前监听端口与 Manager.pgExtra 基础上额外放行 extraTCP/extraUDP。
func (m *Manager) SyncPortGuardNFTWithExtra(_ context.Context, extraTCP, extraUDP []int) {
	if m.portGuardNFT == nil {
		return
	}
	// FA-A-M11：确保 fail-open 删表失败置位 pgNeedDeleteRetry 后能拉起 1 秒重试循环（在 pgSyncMu 解锁后执行）。
	defer m.ensurePortGuardLoop()
	m.pgSyncMu.Lock()
	defer m.pgSyncMu.Unlock()
	defer m.syncSocks5FallbackPolicy()

	spec, active, sshEmpty := m.buildPortGuardNFTSpec(extraTCP, extraUDP)
	if sshEmpty {
		// 总闸：任何情况下 SSH 端口并集为空 → 绝对不允许启用端口防护，立即删表并报 ssh_unknown
		m.pgMu.Lock()
		if m.pgDisk.State != "off_local" {
			m.pgDisk.State = "error"
			m.pgDisk.Reason = "ssh_unknown"
			m.pgDisk.PendingConfig = nil
			m.pgDisk.PendingDeadline = 0
			m.pgMonoDeadline = time.Time{}
			_ = m.savePortGuardLocked()
		}
		m.pgMu.Unlock()

		delCtx, delCancel := context.WithTimeout(context.Background(), portGuardNFTSyncTimeout)
		if delErr := m.portGuardNFT.ForceDelete(delCtx); delErr != nil && !errors.Is(delErr, nft.ErrUnavailable) && !errors.Is(delErr, nft.ErrNoPermission) {
			m.pgNeedDeleteRetry.Store(true)
		} else {
			m.pgNeedDeleteRetry.Store(false)
		}
		delCancel()
		m.pgLastLeaseUnix.Store(0)
		m.log.Warn("portguard safety gate triggered: SSH port set is empty; failing open")
		m.notifyPortGuardStateChange()
		return
	}

	// 建表前再次检查 off_local（防止在收集监听端口期间并发触发 -portguard-off，避免用旧快照把表重建回来）
	if active {
		m.pgMu.Lock()
		consumedOff := m.consumeOffLocalMarkerLocked()
		isOffLocal := consumedOff || m.pgDisk.State == "off_local"
		m.pgMu.Unlock()
		if isOffLocal {
			spec = nft.PortGuardSpec{Enabled: false}
			active = false
		}
	}

	nftCtx, cancel := context.WithTimeout(context.Background(), portGuardNFTSyncTimeout)
	defer cancel()

	if err := m.portGuardNFT.Sync(nftCtx, spec); err != nil {
		if !active && (errors.Is(err, nft.ErrUnavailable) || errors.Is(err, nft.ErrNoPermission)) {
			m.log.Debug("skip portguard cleanup without nft capability", "err", err)
			return
		}
		// nft 报错 → 一律放行（使用全新超时上下文删表，失败则置位重试）并上报原因
		reason := "nft_error"
		if errors.Is(err, nft.ErrUnavailable) {
			reason = "no_nft"
		} else if errors.Is(err, nft.ErrNoPermission) {
			reason = "no_permission"
		}
		m.pgMu.Lock()
		if m.pgDisk.State != "off_local" {
			m.pgDisk.State = "error"
			m.pgDisk.Reason = reason
			m.pgDisk.PendingConfig = nil
			m.pgDisk.PendingDeadline = 0
			m.pgMonoDeadline = time.Time{}
			_ = m.savePortGuardLocked()
		}
		m.pgMu.Unlock()

		delCtx, delCancel := context.WithTimeout(context.Background(), portGuardNFTSyncTimeout)
		if delErr := m.portGuardNFT.ForceDelete(delCtx); delErr != nil && !errors.Is(delErr, nft.ErrUnavailable) && !errors.Is(delErr, nft.ErrNoPermission) {
			m.pgNeedDeleteRetry.Store(true)
			m.log.Warn("portguard fail-open ForceDelete failed; will retry", "err", delErr)
		} else {
			m.pgNeedDeleteRetry.Store(false)
		}
		delCancel()
		m.pgLastLeaseUnix.Store(0)
		m.log.Warn("sync nftables portguard failed; failing open", "reason", reason, "err", err)
		m.notifyPortGuardStateChange()
		return
	}

	m.pgNeedDeleteRetry.Store(false)
	if active {
		m.pgLastLeaseUnix.Store(time.Now().Unix())
	} else {
		m.pgLastLeaseUnix.Store(0)
	}
}

func (m *Manager) effectivePortGuardConfigLocked() (*wire.PortGuardApply, []int) {
	switch m.pgDisk.State {
	case "pending":
		if m.pgDisk.PendingConfig != nil && m.pgDisk.PendingConfig.Enabled {
			return m.pgDisk.PendingConfig, m.pgDisk.PinnedSSHPorts
		}
	case "active":
		if m.pgDisk.ConfirmedConfig != nil && m.pgDisk.ConfirmedConfig.Enabled {
			return m.pgDisk.ConfirmedConfig, m.pgDisk.PinnedSSHPorts
		}
	case "reverted":
		// 若回滚到了上一份已开启的确认配置，则继续按该确认配置生效
		if m.pgDisk.ConfirmedConfig != nil && m.pgDisk.ConfirmedConfig.Enabled {
			return m.pgDisk.ConfirmedConfig, m.pgDisk.PinnedSSHPorts
		}
	}
	return nil, nil
}

func (m *Manager) buildPortGuardNFTSpec(extraTCP, extraUDP []int) (spec nft.PortGuardSpec, active bool, sshEmpty bool) {
	m.pgMu.Lock()
	if m.consumeOffLocalMarkerLocked() {
		m.pgMu.Unlock()
		return nft.PortGuardSpec{Enabled: false}, false, false
	}
	cfg, pinnedSSH := m.effectivePortGuardConfigLocked()
	var cfgCopy wire.PortGuardApply
	hasCfg := cfg != nil
	if hasCfg {
		cfgCopy = clonePortGuardApply(*cfg)
	}
	pinnedCopy := append([]int(nil), pinnedSSH...)
	mgrExtraTCP := append([]int(nil), m.pgExtraTCP...)
	if m.pgTempRelayProbeTCP > 0 {
		mgrExtraTCP = append(mgrExtraTCP, m.pgTempRelayProbeTCP)
	}
	mgrExtraUDP := append([]int(nil), m.pgExtraUDP...)
	m.pgMu.Unlock()

	if !hasCfg {
		return nft.PortGuardSpec{Enabled: false}, false, false
	}

	// 总闸：SSH 端口并集为空时绝不启用端口防护
	sshUnion := unionInts(pinnedCopy, cfgCopy.SSHPorts)
	if len(sshUnion) == 0 {
		return nft.PortGuardSpec{Enabled: false}, false, true
	}

	zTCP, zUDP := m.collectAllZProxyPortsForPortGuard()
	allowTCP := make([]int, 0, len(zTCP)+len(mgrExtraTCP)+len(extraTCP)+len(sshUnion)+8)
	allowUDP := make([]int, 0, len(zUDP)+len(mgrExtraUDP)+len(extraUDP)+8)
	allowTCP = append(allowTCP, zTCP...)
	allowTCP = append(allowTCP, mgrExtraTCP...)
	allowTCP = append(allowTCP, extraTCP...)
	allowTCP = append(allowTCP, sshUnion...)
	allowUDP = append(allowUDP, zUDP...)
	allowUDP = append(allowUDP, mgrExtraUDP...)
	allowUDP = append(allowUDP, extraUDP...)

	var customCIDR []nft.PortGuardCIDRRule
	for _, p := range cfgCopy.Ports {
		if p.Port < 1 || p.Port > 65535 {
			continue
		}
		end := p.End
		if end < p.Port {
			end = p.Port
		}
		if end > 65535 {
			end = 65535
		}
		if len(p.CIDRs) == 0 {
			for port := p.Port; port <= end; port++ {
				if p.Proto == "udp" {
					allowUDP = append(allowUDP, port)
				} else {
					allowTCP = append(allowTCP, port)
				}
			}
			continue
		}
		var v4, v6 []netip.Prefix
		for _, raw := range p.CIDRs {
			pref, err := parsePortGuardCIDR(raw)
			if err != nil {
				continue
			}
			if pref.Addr().Is4() {
				v4 = append(v4, pref)
			} else {
				v6 = append(v6, pref)
			}
		}
		if len(v4) > 0 || len(v6) > 0 {
			customCIDR = append(customCIDR, nft.PortGuardCIDRRule{
				Proto: p.Proto,
				Port:  p.Port,
				End:   end,
				V4:    v4,
				V6:    v6,
			})
		}
	}

	return nft.PortGuardSpec{
		Enabled:    true,
		AllowTCP:   allowTCP,
		AllowUDP:   allowUDP,
		CustomCIDR: customCIDR,
	}, true, false
}

func (m *Manager) collectAllZProxyPortsForPortGuard() (tcpPorts, udpPorts []int) {
	tcpPorts, udpPorts = m.collectAllListeningPorts()
	if m.decoyMgr != nil {
		if dp := m.decoyMgr.ListeningPort(); dp > 0 {
			tcpPorts = append(tcpPorts, dp)
		}
	}
	return tcpPorts, udpPorts
}

// collectDesiredZProxyPorts 从即将应用的 ConfigApply 计算所有需要提前放行的 ZProxy 端口（先放行再监听）。
func collectDesiredZProxyPorts(cfg wire.ConfigApply) (tcpPorts, udpPorts []int) {
	for _, spec := range cfg.Inbounds {
		switch spec.Protocol {
		case wire.ProtoHysteria2:
			if spec.Port > 0 {
				udpPorts = append(udpPorts, spec.Port)
			}
			var hs wire.Hysteria2Settings
			if err := json.Unmarshal(spec.Settings, &hs); err == nil {
				if hs.PortHopStart > 0 && hs.PortHopEnd >= hs.PortHopStart && hs.PortHopEnd-hs.PortHopStart <= 10000 {
					for p := hs.PortHopStart; p <= hs.PortHopEnd; p++ {
						udpPorts = append(udpPorts, p)
					}
				}
			}
		case wire.ProtoSS2022:
			var ss wire.SS2022Settings
			_ = json.Unmarshal(spec.Settings, &ss)
			if ss.Method == "2022-blake3-chacha20-poly1305" {
				for _, u := range spec.Users {
					if u.Port > 0 {
						tcpPorts = append(tcpPorts, u.Port)
						if ss.UDP {
							udpPorts = append(udpPorts, u.Port)
						}
					}
				}
			} else if spec.Port > 0 {
				tcpPorts = append(tcpPorts, spec.Port)
				if ss.UDP {
					udpPorts = append(udpPorts, spec.Port)
				}
			}
		case wire.ProtoSnell:
			for _, u := range spec.Users {
				if u.Port > 0 {
					tcpPorts = append(tcpPorts, u.Port)
					udpPorts = append(udpPorts, u.Port)
				}
			}
		case wire.ProtoSocks5:
			if spec.Port > 0 {
				tcpPorts = append(tcpPorts, spec.Port)
			}
			// FA-A-M12：与 collectAllListeningPorts 对齐，精确解析自定义 udp_port 与 udp_fallback_port 范围。
			if udpPort, fbStart, fbEnd, err := socks5.ResolveUDPRelayPorts(spec.Port, spec.Settings); err == nil {
				if udpPort > 0 {
					udpPorts = append(udpPorts, udpPort)
				}
				if fbStart > 0 && fbEnd >= fbStart {
					for p := fbStart; p <= fbEnd; p++ {
						udpPorts = append(udpPorts, p)
					}
				}
			}
		default:
			if spec.Port > 0 {
				tcpPorts = append(tcpPorts, spec.Port)
				if spec.Protocol == wire.ProtoShadowsocks || xrayInboundUsesUDP(spec) {
					udpPorts = append(udpPorts, spec.Port)
				}
			}
		}
	}
	for _, f := range cfg.Forwards {
		if f.Port <= 0 {
			continue
		}
		netLow := strings.ToLower(f.Network)
		if netLow == "" || strings.Contains(netLow, "tcp") {
			tcpPorts = append(tcpPorts, f.Port)
		}
		if strings.Contains(netLow, "udp") {
			udpPorts = append(udpPorts, f.Port)
		}
	}
	return tcpPorts, udpPorts
}

func (m *Manager) portGuardNeedsLoop() bool {
	if m.pgNeedDeleteRetry.Load() {
		return true
	}
	if m.portGuardNFT != nil && m.portGuardNFT.Active() {
		return true
	}
	m.pgMu.Lock()
	defer m.pgMu.Unlock()
	switch m.pgDisk.State {
	case "active", "pending":
		return true
	case "reverted":
		return m.pgDisk.ConfirmedConfig != nil && m.pgDisk.ConfirmedConfig.Enabled
	default:
		return false
	}
}

func (m *Manager) ensurePortGuardLoop() {
	if m.closed.Load() || m.portGuardNFT == nil {
		return
	}
	if m.portGuardNeedsLoop() {
		m.startPortGuardLoop()
	}
}

// startPortGuardLoop 按需启动 1 秒轮询循环（仅端口防护启用/待确认/待删表重试时运行）：
// 检查 pending 超时与本地 -portguard-off 状态文件、每 60 秒重扫 SSH 端口、每 5 分钟刷新 lease 集合。
func (m *Manager) startPortGuardLoop() {
	if m.portGuardNFT == nil || m.closed.Load() {
		return
	}
	tickDur := m.pgTickDur
	if tickDur <= 0 {
		tickDur = time.Second
	}
	lastSSHScan := time.Now()
	m.pgLoop.Start(context.Background(), tickDur, func() {
		m.portGuardTick(&lastSSHScan)
	}, m.portGuardNeedsLoop)
}

func (m *Manager) stopPortGuardLoop() {
	m.pgLoop.Stop()
}

func (m *Manager) portGuardTick(lastSSHScan *time.Time) {
	now := time.Now()

	// 0. 若之前 fail-open 删表失败，每秒持续重试直到删表成功
	if m.pgNeedDeleteRetry.Load() {
		m.forceDeletePortGuardWithRetry()
	}

	// 1. 轮询独立标记文件 portguard.off（≤2 秒响应 `zproxy-agent -portguard-off`）：先改状态，再在 pgSyncMu 下删表
	m.pgMu.Lock()
	consumedOff := m.consumeOffLocalMarkerLocked()
	m.pgMu.Unlock()
	if consumedOff {
		m.log.Warn("detected local portguard.off marker; disabling portguard immediately")
		m.forceDeletePortGuardWithRetry()
		m.notifyPortGuardStateChange()
		return
	}

	// 2. pending 倒计时（单调时钟与墙钟取先到者）
	m.pgMu.Lock()
	if m.pgDisk.State == "pending" {
		expired := (!m.pgMonoDeadline.IsZero() && !now.Before(m.pgMonoDeadline)) ||
			(m.pgDisk.PendingDeadline > 0 && now.Unix() >= m.pgDisk.PendingDeadline)
		if expired {
			m.log.Warn("portguard pending confirmation timed out; reverting locally", "revision", m.pgDisk.Revision)
			m.revertPendingLocked("confirm_timeout")
			m.pgMu.Unlock()
			m.SyncPortGuardNFT(context.Background())
			m.notifyPortGuardStateChange()
			return
		}
	}
	isEffective := m.pgDisk.State == "active" || m.pgDisk.State == "pending" ||
		(m.pgDisk.State == "reverted" && m.pgDisk.ConfirmedConfig != nil && m.pgDisk.ConfirmedConfig.Enabled)
	m.pgMu.Unlock()

	if !isEffective {
		return
	}

	// 3. 运行中每 60 秒重扫 SSH 端口：新端口自动加入放行，旧端口在下次确认前不移除
	if now.Sub(*lastSSHScan) >= portGuardSSHRescanInterval {
		*lastSSHScan = now
		detected := m.detectSSHPorts()
		if len(detected) > 0 {
			m.pgMu.Lock()
			merged := unionInts(m.pgDisk.PinnedSSHPorts, detected)
			added := len(merged) > len(m.pgDisk.PinnedSSHPorts)
			if added {
				m.pgDisk.PinnedSSHPorts = merged
				_ = m.savePortGuardLocked()
			}
			m.pgMu.Unlock()
			if added {
				m.log.Info("portguard detected new SSH port; allowing automatically", "ssh_ports", merged)
				m.SyncPortGuardNFT(context.Background())
				m.notifyPortGuardStateChange()
			}
		}
	}

	// 4. 每 5 分钟（或缩短租约的 lease/3）单事务刷新 lease 集合；
	// 若续租失败（例如外部 firewalld / nft flush ruleset 清掉了表），立即触发全量重建，仍失败则走 fail-open。
	if last := m.pgLastLeaseUnix.Load(); last > 0 && m.portGuardNFT != nil && m.portGuardNFT.Active() {
		renewDur := m.pgRenewDur
		if renewDur <= 0 {
			renewDur = nft.DefaultPortGuardLease / 3
		}
		if leaseRenewDue(now, last, renewDur) {
			m.pgSyncMu.Lock()
			ctx, cancel := context.WithTimeout(context.Background(), portGuardNFTSyncTimeout)
			err := m.portGuardNFT.RenewLease(ctx)
			cancel()
			m.pgSyncMu.Unlock()
			if err != nil {
				m.log.Warn("renew portguard nft lease failed; triggering full rebuild", "err", err)
				m.SyncPortGuardNFT(context.Background())
			} else {
				m.pgLastLeaseUnix.Store(time.Now().Unix())
			}
		}
	}
}

// CollectPortGuardReport 组装当前端口防护状态快照；includeDrops=true 时一并采集 60 秒增量丢弃统计。
func (m *Manager) CollectPortGuardReport(includeDrops bool) wire.PortGuardReport {
	var drops []wire.PortGuardDrop
	if includeDrops && m.portGuardNFT != nil && m.portGuardNFT.Active() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		drops = m.portGuardNFT.ReadDrops(ctx)
		cancel()
	}

	m.pgMu.Lock()
	if includeDrops && len(m.pgPendingDrops) > 0 {
		drops = mergePortGuardDrops(m.pgPendingDrops, drops)
		m.pgPendingDrops = nil
	}
	state := m.pgDisk.State
	if state == "" {
		state = "off"
	}
	rev := m.pgDisk.Revision
	reason := m.pgDisk.Reason
	var activeRev int64
	if m.pgDisk.ConfirmedConfig != nil && m.pgDisk.ConfirmedConfig.Enabled {
		activeRev = m.pgDisk.ConfirmedConfig.Revision
	}
	var deadlineIn int
	if state == "pending" {
		remMono := int(time.Until(m.pgMonoDeadline).Seconds())
		remWall := int(m.pgDisk.PendingDeadline - time.Now().Unix())
		rem := remMono
		if remWall < rem || m.pgMonoDeadline.IsZero() {
			rem = remWall
		}
		if rem < 0 {
			rem = 0
		}
		deadlineIn = rem
	}
	cfg, pinnedSSH := m.effectivePortGuardConfigLocked()
	var sshPorts []int
	if cfg != nil {
		sshPorts = unionInts(pinnedSSH, cfg.SSHPorts)
	}
	var cfgCopy *wire.PortGuardApply
	if cfg != nil {
		cp := clonePortGuardApply(*cfg)
		cfgCopy = &cp
	}
	persistedState := m.pgPersistedState
	if persistedState == "" {
		persistedState = "off"
	}
	persistErr := m.pgPersistError
	m.pgMu.Unlock()

	kernelState := "off"
	if m.portGuardNFT != nil && m.portGuardNFT.Active() {
		kernelState = "active"
	}

	allowed := m.buildPortGuardAllowedList(cfgCopy, sshPorts)
	return wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       rev,
		State:          state,
		KernelState:    kernelState,
		PersistedState: persistedState,
		PersistError:   persistErr,
		DeadlineIn:     deadlineIn,
		ActiveRevision: activeRev,
		Reason:         reason,
		SSHPorts:       sshPorts,
		Allowed:        allowed,
		Drops:          drops,
	}
}

// RequeuePortGuardDrops 在 port_guard.report 发送失败时将已消费的丢包增量放回，供下次上报合并补发（A05）。
func (m *Manager) RequeuePortGuardDrops(drops []wire.PortGuardDrop) {
	if len(drops) == 0 {
		return
	}
	m.pgMu.Lock()
	m.pgPendingDrops = mergePortGuardDrops(m.pgPendingDrops, drops)
	m.pgMu.Unlock()
}

func mergePortGuardDrops(a, b []wire.PortGuardDrop) []wire.PortGuardDrop {
	const maxMergedDrops = 4096
	type dropKey struct {
		proto string
		port  int
		ip    string
	}
	agg := make(map[dropKey]wire.PortGuardDrop, len(a)+len(b))
	add := func(list []wire.PortGuardDrop) {
		for _, d := range list {
			if d.Count <= 0 {
				continue
			}
			k := dropKey{proto: d.Proto, port: d.Port, ip: d.IP}
			cur, ok := agg[k]
			if !ok && len(agg) >= maxMergedDrops {
				continue
			}
			cur.Proto = d.Proto
			cur.Port = d.Port
			cur.IP = d.IP
			cur.Count += d.Count
			if d.Time > cur.Time {
				cur.Time = d.Time
			}
			agg[k] = cur
		}
	}
	add(a)
	add(b)
	if len(agg) == 0 {
		return nil
	}
	out := make([]wire.PortGuardDrop, 0, len(agg))
	for _, d := range agg {
		out = append(out, d)
	}
	slices.SortFunc(out, func(x, y wire.PortGuardDrop) int {
		if x.Proto != y.Proto {
			if x.Proto < y.Proto {
				return -1
			}
			return 1
		}
		if x.Port != y.Port {
			return x.Port - y.Port
		}
		if x.IP < y.IP {
			return -1
		}
		if x.IP > y.IP {
			return 1
		}
		return 0
	})
	return out
}

func (m *Manager) buildPortGuardAllowedList(cfg *wire.PortGuardApply, sshPorts []int) []wire.PortGuardAllowed {
	if cfg == nil {
		return nil
	}
	var out []wire.PortGuardAllowed
	for _, p := range sshPorts {
		out = append(out, wire.PortGuardAllowed{Proto: "tcp", Port: p, Source: "ssh", Label: "SSH"})
	}

	// 1. 入站（带 tag 标签，支持 Hysteria2 跳跃端口段与 SS2022 chacha20 每用户端口）
	m.mu.Lock()
	specs := make([]wire.InboundSpec, 0, len(m.inbounds))
	for _, cur := range m.inbounds {
		specs = append(specs, cur.spec)
	}
	sm := m.snellMgr
	fm := m.forwards
	dm := m.decoyMgr
	m.mu.Unlock()

	for _, spec := range specs {
		switch spec.Protocol {
		case wire.ProtoHysteria2:
			if spec.Port > 0 {
				out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: spec.Port, Source: "zproxy", Label: spec.Tag})
			}
			var hs wire.Hysteria2Settings
			if err := json.Unmarshal(spec.Settings, &hs); err == nil {
				if hs.PortHopStart > 0 && hs.PortHopEnd >= hs.PortHopStart && hs.PortHopEnd-hs.PortHopStart <= 10000 {
					out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: hs.PortHopStart, End: hs.PortHopEnd, Source: "zproxy", Label: spec.Tag + " (port-hop)"})
				}
			}
		case wire.ProtoSS2022:
			var ss wire.SS2022Settings
			_ = json.Unmarshal(spec.Settings, &ss)
			if ss.Method == "2022-blake3-chacha20-poly1305" {
				for _, u := range spec.Users {
					if u.Port > 0 {
						out = append(out, wire.PortGuardAllowed{Proto: "tcp", Port: u.Port, Source: "zproxy", Label: spec.Tag})
						if ss.UDP {
							out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: u.Port, Source: "zproxy", Label: spec.Tag})
						}
					}
				}
			} else if spec.Port > 0 {
				out = append(out, wire.PortGuardAllowed{Proto: "tcp", Port: spec.Port, Source: "zproxy", Label: spec.Tag})
				if ss.UDP {
					out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: spec.Port, Source: "zproxy", Label: spec.Tag})
				}
			}
		case wire.ProtoSocks5:
			if spec.Port > 0 {
				out = append(out, wire.PortGuardAllowed{Proto: "tcp", Port: spec.Port, Source: "zproxy", Label: spec.Tag})
			}
			// FA-A-M12：上报自定义 udp_port 与 udp_fallback_port 范围，udp:false 时不再误报 UDP。
			if udpPort, fbStart, fbEnd, err := socks5.ResolveUDPRelayPorts(spec.Port, spec.Settings); err == nil {
				if udpPort > 0 {
					out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: udpPort, Source: "zproxy", Label: spec.Tag})
				}
				if fbStart > 0 && fbEnd >= fbStart {
					out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: fbStart, End: fbEnd, Source: "zproxy", Label: spec.Tag + " (udp-fallback)"})
				}
			}
		default:
			if spec.Port > 0 {
				out = append(out, wire.PortGuardAllowed{Proto: "tcp", Port: spec.Port, Source: "zproxy", Label: spec.Tag})
				if spec.Protocol == wire.ProtoShadowsocks || xrayInboundUsesUDP(spec) {
					out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: spec.Port, Source: "zproxy", Label: spec.Tag})
				}
			}
		}
	}

	// 2. Snell 子进程每用户端口
	if sm != nil {
		st, su := sm.ListeningPorts()
		for _, p := range st {
			out = append(out, wire.PortGuardAllowed{Proto: "tcp", Port: p, Source: "zproxy", Label: "snell"})
		}
		for _, p := range su {
			out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: p, Source: "zproxy", Label: "snell"})
		}
	}

	// 3. 转发规则（含端口范围中转展开的每条规则，带转发 tag）
	if fm != nil {
		out = append(out, fm.ListeningPortAllowed()...)
	}

	// 4. Reality 诱饵站点监听口
	if dm != nil {
		if dp := dm.ListeningPort(); dp > 0 {
			out = append(out, wire.PortGuardAllowed{Proto: "tcp", Port: dp, Source: "zproxy", Label: "decoy"})
		}
	}

	// 5. 自定义放行端口
	for _, cp := range cfg.Ports {
		out = append(out, wire.PortGuardAllowed{
			Proto:  cp.Proto,
			Port:   cp.Port,
			End:    cp.End,
			Source: "custom",
		})
	}
	return out
}

// isPureRelaxation 判断 next 是否是 prev 的纯放宽（不收紧任何端口、不缩小任何来源 CIDR）。拿不准一律返回 false。
func isPureRelaxation(prev, next *wire.PortGuardApply, detectedSSH []int) bool {
	if next == nil || !next.Enabled {
		return true
	}
	if prev == nil || !prev.Enabled {
		return false
	}
	nextSSH := unionInts(detectedSSH, next.SSHPorts)
	for _, p := range prev.SSHPorts {
		if !slices.Contains(nextSSH, p) {
			return false
		}
	}
	for _, oldRule := range prev.Ports {
		if !portRuleCoveredBy(oldRule, next.Ports) {
			return false
		}
	}
	return true
}

func portRuleCoveredBy(oldRule wire.PortGuardPort, nextRules []wire.PortGuardPort) bool {
	oldEnd := oldRule.End
	if oldEnd < oldRule.Port {
		oldEnd = oldRule.Port
	}
	for _, nr := range nextRules {
		if nr.Proto != oldRule.Proto {
			continue
		}
		nEnd := nr.End
		if nEnd < nr.Port {
			nEnd = nr.Port
		}
		if nr.Port > oldRule.Port || nEnd < oldEnd {
			continue
		}
		// 新规则无来源限制（空 CIDRs）必然覆盖旧规则
		if len(nr.CIDRs) == 0 {
			return true
		}
		if len(oldRule.CIDRs) == 0 {
			continue
		}
		allOldCovered := true
		for _, oc := range oldRule.CIDRs {
			if !slices.Contains(nr.CIDRs, oc) {
				allOldCovered = false
				break
			}
		}
		if allOldCovered {
			return true
		}
	}
	return false
}

func samePortGuardConfig(a, b wire.PortGuardApply) bool {
	if a.Enabled != b.Enabled {
		return false
	}
	if !slices.Equal(unionInts(a.SSHPorts, nil), unionInts(b.SSHPorts, nil)) {
		return false
	}
	if len(a.Ports) != len(b.Ports) {
		return false
	}
	for i := range a.Ports {
		if a.Ports[i].Proto != b.Ports[i].Proto ||
			a.Ports[i].Port != b.Ports[i].Port ||
			a.Ports[i].End != b.Ports[i].End ||
			!slices.Equal(a.Ports[i].CIDRs, b.Ports[i].CIDRs) {
			return false
		}
	}
	return true
}

func clonePortGuardApply(a wire.PortGuardApply) wire.PortGuardApply {
	cp := a
	if len(a.SSHPorts) > 0 {
		cp.SSHPorts = append([]int(nil), a.SSHPorts...)
	}
	if len(a.Ports) > 0 {
		cp.Ports = make([]wire.PortGuardPort, len(a.Ports))
		for i, p := range a.Ports {
			cp.Ports[i] = p
			if len(p.CIDRs) > 0 {
				cp.Ports[i].CIDRs = append([]string(nil), p.CIDRs...)
			}
		}
	}
	return cp
}

func unionInts(a, b []int) []int {
	seen := make(map[int]bool, len(a)+len(b))
	for _, v := range a {
		if v > 0 && v <= 65535 {
			seen[v] = true
		}
	}
	for _, v := range b {
		if v > 0 && v <= 65535 {
			seen[v] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]int, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

func parsePortGuardCIDR(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, errors.New("empty cidr")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
