package manager

import (
	"context"

	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

// ApplyAccessRules 将主控下发的 V9C 访问控制规则同步到内核路由引擎与 Snell 审计器。
func (m *Manager) ApplyAccessRules(ctx context.Context, apply wire.AccessRulesApply) {
	if m.router != nil {
		m.router.SetAccessRules(apply)
	}
	if m.snellMgr != nil {
		m.snellMgr.ApplyAccessRules(ctx, apply)
	}
}

// SetOnAccessRuleHit 注册访问控制规则命中回调（由 Agent Client 批量回传主控）。
func (m *Manager) SetOnAccessRuleHit(fn func(wire.AccessRuleHit)) {
	if m.router != nil {
		m.router.SetAccessRuleCallbacks(fn, func(info tracker.Info) {
			m.mu.Lock()
			al := m.accessLog
			m.mu.Unlock()
			if al != nil {
				al.Log(info)
			}
		})
	}
	if m.snellMgr != nil {
		m.snellMgr.SetOnAccessRuleHit(fn)
	}
}
