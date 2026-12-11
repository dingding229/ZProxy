package manager

import (
	"path/filepath"
	"sort"

	"zproxy/internal/agent/snell"
	"zproxy/internal/wire"
)

// DiagSnapshot 为节点一键自检提供 Manager 内部状态的只读快照。
type DiagSnapshot struct {
	DataDir           string
	Revision          int64
	Inbounds          []wire.InboundSpec
	SnellDiag         snell.DiagInfo
	AccessLogDir      string
	AccessLogKeepDays int
	GeoDataDir        string
	GeoDataSpec       *wire.GeoDataSpec
	GeoFiles           map[string]string
	LastConfigResult   *wire.ConfigResult
	IPBlockActiveCount int
	IPBlockNFTChecked  bool
	IPBlockNFTAvail    bool
	IPBlockNFTErr      string
}

// DiagSnapshot 返回当前 Manager 运行状态的只读快照（不修改任何配置或状态）。
func (m *Manager) DiagSnapshot() DiagSnapshot {
	if m == nil {
		return DiagSnapshot{}
	}
	m.mu.Lock()
	snap := DiagSnapshot{
		DataDir:     m.dataDir,
		Revision:    m.revision.Load(),
		GeoDataDir:  filepath.Join(m.dataDir, "geodata"),
		GeoDataSpec: m.lastGeoData,
	}
	for _, mi := range m.inbounds {
		if mi != nil {
			snap.Inbounds = append(snap.Inbounds, mi.spec)
		}
	}
	if m.hasApplyRes {
		resCopy := m.lastApplyRes
		resCopy.Errors = append([]wire.InboundError(nil), m.lastApplyRes.Errors...)
		snap.LastConfigResult = &resCopy
	}
	sm := m.snellMgr
	m.mu.Unlock()
	al := m.accessLog.Load()
	gc := m.geoCache.Load()

	sort.Slice(snap.Inbounds, func(i, j int) bool {
		if m.ipBlocker != nil {
		snap.IPBlockActiveCount = m.ipBlocker.ActiveCount()
	}
	if m.ipBlockNFT != nil {
		snap.IPBlockNFTChecked, snap.IPBlockNFTAvail, snap.IPBlockNFTErr = m.ipBlockNFT.Status()
	}
	return snap.Inbounds[i].Tag < snap.Inbounds[j].Tag
	})

	if al != nil {
		snap.AccessLogDir = al.Dir()
		snap.AccessLogKeepDays = al.KeepDays()
	}
	if gc != nil {
		snap.GeoDataDir = gc.Dir()
		snap.GeoFiles = gc.Snapshot()
	}
	if sm != nil {
		snap.SnellDiag = sm.DiagSnapshot()
		if snap.LastConfigResult != nil {
			if rw := sm.RuntimeWarnings(); len(rw) > 0 {
				snap.LastConfigResult.Errors = append(snap.LastConfigResult.Errors, rw...)
			}
		}
	}
	if m.ipBlocker != nil {
		snap.IPBlockActiveCount = m.ipBlocker.ActiveCount()
	}
	if m.ipBlockNFT != nil {
		snap.IPBlockNFTChecked, snap.IPBlockNFTAvail, snap.IPBlockNFTErr = m.ipBlockNFT.Status()
	}
	return snap
}
