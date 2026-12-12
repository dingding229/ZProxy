package manager

import (
	"context"

	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/snell"
	"zproxy/internal/wire"
)

func (m *Manager) SetSnellBins(v5, v6 string) {
	if m.snellMgr != nil {
		m.snellMgr.SetBinPaths(snell.BinPaths{V5: v5, V6: v6})
	}
}

func (m *Manager) SetSnellAuditBinDir(dir string) {
	if m.snellMgr != nil {
		m.snellMgr.SetAuditBinDir(dir)
	}
}

// SetOnRuntimeWarnChange 注册运行期告警变化回调（如 Snell 连续启动失败、审计降级或 nft 跳跃链对账状态变化），用于实时上报主控。
func (m *Manager) SetOnRuntimeWarnChange(fn func()) {
	m.mu.Lock()
	m.onRuntimeWarnChange = fn
	m.mu.Unlock()
	if m.snellMgr != nil {
		m.snellMgr.SetOnRuntimeWarnChange(fn)
	}
}

func (m *Manager) CollectSnellTraffic(ctx context.Context) {
	if m.snellMgr != nil {
		m.snellMgr.CollectTraffic(ctx)
	}
}

func (m *Manager) HasSnellUser(userID int64) bool {
	if m.snellMgr == nil {
		return false
	}
	return m.snellMgr.HasUser(userID)
}

func (m *Manager) ListSnellConns(userID int64) []wire.ConnInfo {
	if m.snellMgr == nil {
		return nil
	}
	return m.snellMgr.ListConnections(userID)
}

func (m *Manager) KillSnellConns(ids []string) {
	if m.snellMgr == nil {
		return
	}
	m.snellMgr.KillConnections(ids)
}

func (m *Manager) KillSnellUser(userID int64) {
	if m.snellMgr == nil {
		return
	}
	m.snellMgr.KillUser(userID)
}

func (m *Manager) SetNFTManager(nm *nft.Manager) {
	m.mu.Lock()
	m.nftMgr = nm
	sm := m.snellMgr
	m.mu.Unlock()
	if sm != nil {
		sm.SetNFTManager(nm)
	}
}
