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

func (m *Manager) SetSnellBinPaths(bins snell.BinPaths) {
	if m.snellMgr != nil {
		m.snellMgr.SetBinPaths(bins)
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

func (m *Manager) ListSnellConns(userID int64) []wire.ConnInfo {
	if m.snellMgr == nil {
		return nil
	}
	return m.snellMgr.ListConnections(userID)
}

func (m *Manager) ListSnellConnsCached(userID int64) []wire.ConnInfo {
	if m.snellMgr == nil {
		return nil
	}
	all := m.snellMgr.ListConnectionsCached(0)
	if userID <= 0 || len(all) == 0 {
		return all
	}
	out := make([]wire.ConnInfo, 0, len(all))
	for _, c := range all {
		if c.UserID == userID {
			out = append(out, c)
		}
	}
	return out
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
