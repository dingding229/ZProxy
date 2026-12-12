package manager

import (
	"context"
	"errors"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/core"
	"zproxy/internal/core/fdpass"
)

// SetFDStore 注入平滑升级时继承的监听 FD 仓库。
func (m *Manager) SetFDStore(s *upgrade.FDStore) {
	m.mu.Lock()
	m.fdStore = s
	fm := m.forwards
	m.mu.Unlock()
	if fm != nil {
		fm.SetFDStore(s)
	}
}

// CloseUnusedFDs 关闭未被认领的继承 FD。
func (m *Manager) CloseUnusedFDs() {
	m.mu.Lock()
	s := m.fdStore
	m.mu.Unlock()
	if s != nil {
		s.CloseUnused()
	}
}

// PrepareSwitchover 在拉起新进程前停止所有不支持 FD 传递且不使用 SO_REUSEPORT 的入站监听
// （显式实现 PrepareSwitchover 的 Hysteria2 / ShadowTLS，或既非 Exporter 也非 AcceptStopper 的入站），
// 保留使用 SO_REUSEPORT 的入站（如 Xray）继续接收请求直至新进程就绪，实现零停机切换；
// 若切换失败，可调用 RecoverSwitchover 恢复。
func (m *Manager) PrepareSwitchover() {
	type switchoverPreparer interface {
		PrepareSwitchover() error
	}
	type sharedUDPReadPauser interface {
		PauseSharedUDPForSwitchover()
	}

	m.mu.Lock()
	var toPrepare []core.Inbound
	var toPauseUDP []sharedUDPReadPauser
	for tag, cur := range m.inbounds {
		_, isPreparer := cur.inbound.(switchoverPreparer)
		_, isExporter := cur.inbound.(fdpass.Exporter)
		_, isStopper := cur.inbound.(fdpass.AcceptStopper)
		if isPreparer || (!isExporter && !isStopper) {
			toPrepare = append(toPrepare, cur.inbound)
			if isPreparer {
				// 保留引用供 Close / CloseAfterUpgrade / KillByIP 回收，避免升级失败回滚后成为孤儿连接。
				m.drainingInbounds = append(m.drainingInbounds, cur.inbound)
			}
			delete(m.inbounds, tag)
		} else if pauser, ok := cur.inbound.(sharedUDPReadPauser); ok {
			// N25：在 ExportListeners 之前暂停共享 UDP socket 读取，消除父子进程双读窗口；
			// 保留在 m.inbounds 中以便 ExportListeners 导出 FD，并在失败时由 RecoverSwitchover 恢复。
			toPauseUDP = append(toPauseUDP, pauser)
		}
	}
	sm := m.snellMgr
	m.mu.Unlock()

	// 提前 Detach nft 管理器并停止 portHopLoop，避免切换窗口内旧进程用残缺端口集覆写新进程已建好的表（失败时 RecoverSwitchover 会恢复）。
	m.portHopLoop.Stop()
	if m.ipBlockNFT != nil {
		m.ipBlockNFT.Detach()
	}
	if m.ipListNFT != nil {
		m.ipListNFT.Detach()
	}
	if m.portGuardNFT != nil {
		m.portGuardNFT.Detach()
	}

	if sm != nil {
		sm.PrepareSwitchover()
	}
	for _, pauser := range toPauseUDP {
		pauser.PauseSharedUDPForSwitchover()
	}
	for _, inb := range toPrepare {
		if prep, ok := inb.(switchoverPreparer); ok {
			if err := prep.PrepareSwitchover(); err != nil {
				m.log.Warn("inbound prepare switchover failed", "inbound", inb.Tag(), "err", err)
			}
		} else if err := inb.Close(); err != nil {
			m.log.Warn("close inbound before switchover failed", "inbound", inb.Tag(), "err", err)
		}
	}
}

// CleanupIPBlockNFTForDowngrade 在零停机降级到旧版本前直接删表，防止旧版本不认识 inet zproxy_ipblock / inet zproxy_iplist 导致残留；
// 若目标旧版本支持 IP 屏蔽/名单，其启动时会重新建表；若切换失败，RecoverSwitchover 会重新恢复本进程的表。
func (m *Manager) CleanupIPBlockNFTForDowngrade() {
	if m.ipBlockNFT != nil {
		m.ipBlockSyncMu.Lock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := m.ipBlockNFT.ForceDelete(ctx); err != nil {
			if !errors.Is(err, nft.ErrUnavailable) && !errors.Is(err, nft.ErrNoPermission) {
				m.log.Warn("cleanup nftables ipblock table before downgrade failed", "err", err)
			}
		} else {
			m.ipBlockLastSyncUnix.Store(0)
		}
		cancel()
		m.ipBlockNFT.Detach()
		m.ipBlockSyncMu.Unlock()
	}
	if m.ipListNFT != nil {
		m.ipListSyncMu.Lock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := m.ipListNFT.ForceDelete(ctx); err != nil {
			if !errors.Is(err, nft.ErrUnavailable) && !errors.Is(err, nft.ErrNoPermission) {
				m.log.Warn("cleanup nftables iplist table before downgrade failed", "err", err)
			}
		} else {
			m.ipListLastLeaseUnix.Store(0)
		}
		cancel()
		m.ipListNFT.Detach()
		m.ipListSyncMu.Unlock()
	}
	if m.portGuardNFT != nil {
		m.pgSyncMu.Lock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := m.portGuardNFT.ForceDelete(ctx); err != nil {
			if !errors.Is(err, nft.ErrUnavailable) && !errors.Is(err, nft.ErrNoPermission) {
				m.log.Warn("cleanup nftables portguard table before downgrade failed", "err", err)
			}
		} else {
			m.pgLastLeaseUnix.Store(0)
		}
		cancel()
		m.portGuardNFT.Detach()
		m.pgSyncMu.Unlock()
	}
}

// RecoverSwitchover 在平滑切换失败后重新加载 applied.json，恢复 PrepareSwitchover 关闭的入站与 nftables 接管。
func (m *Manager) RecoverSwitchover(ctx context.Context) {
	if m.nftMgr != nil {
		m.nftMgr.Reattach()
	}
	if m.ipBlockNFT != nil {
		m.ipBlockNFT.Reattach()
	}
	if m.ipListNFT != nil {
		m.ipListNFT.Reattach()
	}
	if m.portGuardNFT != nil {
		m.portGuardNFT.Reattach()
	}
	type sharedUDPReadResumer interface {
		ResumeSharedUDPAfterSwitchover()
	}
	m.mu.Lock()
	var toResumeUDP []sharedUDPReadResumer
	for _, cur := range m.inbounds {
		if r, ok := cur.inbound.(sharedUDPReadResumer); ok {
			toResumeUDP = append(toResumeUDP, r)
		}
	}
	m.mu.Unlock()
	for _, r := range toResumeUDP {
		r.ResumeSharedUDPAfterSwitchover()
	}
	if err := m.LoadApplied(ctx); err != nil {
		m.log.Warn("recover switchover failed", "err", err)
	}
	m.SyncIPBlockNFT(context.Background())
	m.SyncIPListNFT(context.Background())
	m.SyncPortGuardNFT(context.Background())
}

// ExportListeners 导出所有支持 FD 传递的监听 socket（端口转发 + Socks5 / SS2022 / AnyTLS 等入站）。
func (m *Manager) ExportListeners() ([]upgrade.ExportedFD, error) {
	var out []upgrade.ExportedFD
	if m.forwards != nil {
		fwdFDs, err := m.forwards.ExportListeners()
		if err != nil {
			m.log.Warn("export forward listeners failed", "err", err)
		} else {
			out = append(out, fwdFDs...)
		}
	}

	m.mu.Lock()
	inbounds := make([]core.Inbound, 0, len(m.inbounds))
	for _, cur := range m.inbounds {
		inbounds = append(inbounds, cur.inbound)
	}
	m.mu.Unlock()

	for _, inb := range inbounds {
		exp, ok := inb.(fdpass.Exporter)
		if !ok {
			continue
		}
		fds, err := exp.ExportListeners()
		if err != nil {
			m.log.Warn("export inbound listeners failed", "inbound", inb.Tag(), "err", err)
			continue
		}
		for _, fd := range fds {
			out = append(out, upgrade.ExportedFD{
				Entry: upgrade.FDEntry{
					Tag:     fd.Tag,
					Network: fd.Network,
					Listen:  fd.Listen,
					Port:    fd.Port,
				},
				File: fd.File,
			})
		}
	}
	return out, nil
}

// StopAccepting 在平滑升级切换后停止接受新连接，但保持已建立的连接继续排空，
// 并保留 Snell 子进程与 nftables 规则由新进程认领/接管。
func (m *Manager) StopAccepting() {
	m.mu.Lock()
	inbounds := make([]core.Inbound, 0, len(m.inbounds))
	for _, cur := range m.inbounds {
		inbounds = append(inbounds, cur.inbound)
	}
	fm := m.forwards
	sm := m.snellMgr
	m.mu.Unlock()

	if fm != nil {
		fm.StopAccepting()
	}
	if sm != nil {
		sm.Detach()
	}
	if m.nftMgr != nil {
		m.nftMgr.Detach()
	}
	if m.ipBlockNFT != nil {
		m.ipBlockNFT.Detach()
	}
	if m.ipListNFT != nil {
		m.ipListNFT.Detach()
	}
	if m.portGuardNFT != nil {
		m.portGuardNFT.Detach()
	}
	// 立即停止后台维护循环，避免排空期间与新进程竞争磁盘状态与 nftables 规则（portHopLoop / portguard / iplists / ipblock）。
	m.portHopLoop.Stop()
	m.stopPortGuardLoop()
	m.stopIPListWorker()
	m.stopIPBlockMaintenanceLoop()
	for _, inb := range inbounds {
		if stopper, ok := inb.(fdpass.AcceptStopper); ok {
			if err := stopper.StopAccepting(); err != nil {
				m.log.Warn("inbound stop accepting failed", "inbound", inb.Tag(), "err", err)
			}
		} else if err := inb.Close(); err != nil {
			m.log.Warn("close inbound on stop accepting failed", "inbound", inb.Tag(), "err", err)
		}
	}
}

// CloseAfterUpgrade 在平滑升级排空完成后关闭剩余资源，但不停止 Snell 子进程、不清理 nftables 规则（均已由新进程接管）。
func (m *Manager) CloseAfterUpgrade() {
	m.nftSyncMu.Lock()
	m.closed.Store(true)
	m.nftSyncMu.Unlock()

	if m.nftMgr != nil {
		m.nftMgr.Detach()
	}
	if m.ipBlockNFT != nil {
		m.ipBlockNFT.Detach()
	}
	if m.ipListNFT != nil {
		m.ipListNFT.Detach()
	}
	if m.portGuardNFT != nil {
		m.portGuardNFT.Detach()
	}
	m.portHopLoop.Stop()
	m.stopPortGuardLoop()
	m.stopIPListWorker()
	m.stopIPBlockMaintenanceLoop()
	m.nftSyncWG.Wait()

	m.mu.Lock()
	inbounds := make([]core.Inbound, 0, len(m.inbounds)+len(m.drainingInbounds))
	for tag, cur := range m.inbounds {
		inbounds = append(inbounds, cur.inbound)
		delete(m.inbounds, tag)
	}
	inbounds = append(inbounds, m.drainingInbounds...)
	m.drainingInbounds = nil
	sm := m.snellMgr
	dm := m.decoyMgr
	fm := m.forwards
	om := m.outbounds
	m.mu.Unlock()

	if sm != nil {
		sm.Detach()
	}
	if dm != nil {
		dm.Close()
	}
	if fm != nil {
		fm.Close()
	}
	if om != nil {
		om.Close()
	}
	for _, inb := range inbounds {
		_ = inb.Close()
	}
}
