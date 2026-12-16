package snell

import (
	"context"
	"time"

	"zproxy/internal/wire"
)

const (
	defaultNFTRecoverBase = 30 * time.Second
	defaultNFTRecoverMax  = 5 * time.Minute
)

// SetNFTRecoverBackoff 配置 nftables 不可用时的自动恢复退避间隔（供单元测试覆盖）。
func (m *Manager) SetNFTRecoverBackoff(base, maxDelay time.Duration) {
	m.mu.Lock()
	if base > 0 {
		m.nftRecoverBase = base
	}
	if maxDelay > 0 {
		m.nftRecoverMax = maxDelay
	}
	m.mu.Unlock()
}

func (m *Manager) setPortNFTWarns(warns []wire.InboundError, notify bool) {
	m.warnMu.Lock()
	changed := !equalInboundErrors(m.portNFTWarns, warns)
	if !changed {
		m.warnMu.Unlock()
		return
	}
	if len(warns) == 0 {
		m.portNFTWarns = nil
	} else {
		m.portNFTWarns = append([]wire.InboundError(nil), warns...)
	}
	cb := m.onRuntimeWarnChange
	m.warnMu.Unlock()
	if notify && cb != nil {
		cb()
	}
}

func (m *Manager) setAuditNFTWarns(warns []wire.InboundError, notify bool) {
	m.warnMu.Lock()
	changed := !equalInboundErrors(m.auditNFTWarns, warns)
	if !changed {
		m.warnMu.Unlock()
		return
	}
	if len(warns) == 0 {
		m.auditNFTWarns = nil
	} else {
		m.auditNFTWarns = append([]wire.InboundError(nil), warns...)
	}
	cb := m.onRuntimeWarnChange
	m.warnMu.Unlock()
	if notify && cb != nil {
		cb()
	}
}

func equalInboundErrors(a, b []wire.InboundError) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ensureNFTRecoverLoop 在 (nftRecoverMu, mu) 同一临界区内判断并启动恢复协程，
// 与 nftRecoverLoop 的退出判定成对保护，杜绝丢失唤醒（DIAGFIX2-#3）。
func (m *Manager) ensureNFTRecoverLoop() {
	m.nftRecoverMu.Lock()
	m.mu.Lock()
	if m.closed || (!m.nftBroken && !m.auditNFTBroken) || len(m.procs) == 0 || m.nftRecoverRunning {
		m.mu.Unlock()
		m.nftRecoverMu.Unlock()
		return
	}
	runCtx := m.runCtx
	done := make(chan struct{})
	m.nftRecoverRunning = true
	m.nftRecoverDone = done
	m.mu.Unlock()
	m.nftRecoverMu.Unlock()

	go m.nftRecoverLoop(runCtx, done)
}

func (m *Manager) nftRecoverLoop(ctx context.Context, done chan struct{}) {
	defer close(done)

	m.mu.Lock()
	base := m.nftRecoverBase
	maxDelay := m.nftRecoverMax
	m.mu.Unlock()
	if base <= 0 {
		base = defaultNFTRecoverBase
	}
	if maxDelay <= 0 {
		maxDelay = defaultNFTRecoverMax
	}
	if maxDelay < base {
		maxDelay = base
	}

	delay := base
	for {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			m.nftRecoverMu.Lock()
			m.nftRecoverRunning = false
			m.nftRecoverMu.Unlock()
			return
		case <-timer.C:
		}

		if m.tryRecoverNFT(ctx) {
			// 在与 ensureNFTRecoverLoop 相同的 (nftRecoverMu, mu) 临界区内复核是否被并发 Apply 重新置位，
			// 若已重新置位则重置退避继续循环，绝不丢失唤醒。
			m.nftRecoverMu.Lock()
			m.mu.Lock()
			needContinue := !m.closed && len(m.procs) > 0 && (m.nftBroken || m.auditNFTBroken)
			if !needContinue {
				m.nftRecoverRunning = false
				m.mu.Unlock()
				m.nftRecoverMu.Unlock()
				return
			}
			m.mu.Unlock()
			m.nftRecoverMu.Unlock()
			delay = base
			continue
		}

		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
}

// tryRecoverNFT 在持有 m.nftSyncMu 的前提下读取最新期望并尝试恢复端口计数与审计/嗅探 nftables，
// 防止与并发 Apply 交错导致旧期望覆盖新配置（DIAGFIX2-#2）。
func (m *Manager) tryRecoverNFT(ctx context.Context) bool {
	m.nftSyncMu.Lock()
	defer m.nftSyncMu.Unlock()

	m.mu.Lock()
	if m.closed || len(m.procs) == 0 {
		m.nftBroken = false
		m.auditNFTBroken = false
		m.lastPortNFTFailMsg = ""
		m.mu.Unlock()
		m.setPortNFTWarns(nil, true)
		m.setAuditNFTWarns(nil, true)
		return true
	}
	needPort := m.nftBroken
	needAudit := m.auditNFTBroken
	nm := m.nftMgr
	activeTags := append([]string(nil), m.lastActiveTags...)
	auditBindings := append([]auditUserBinding(nil), m.lastAuditBindings...)
	m.mu.Unlock()

	if !needPort && !needAudit {
		return true
	}

	recoveredAny := false

	if needPort && nm != nil {
		if m.syncPortCountersAndRulesLocked(ctx, nm, activeTags, true) {
			recoveredAny = true
		}
	}

	if needAudit && m.audit != nil {
		m.audit.ResetSniffProbe()
		if m.syncAuditBindingsListLocked(ctx, auditBindings, activeTags, true) {
			recoveredAny = true
		}
	}

	m.mu.Lock()
	stillBroken := !m.closed && len(m.procs) > 0 && (m.nftBroken || m.auditNFTBroken)
	m.mu.Unlock()

	if !stillBroken && recoveredAny {
		m.warnMu.Lock()
		cb := m.onRuntimeWarnChange
		m.warnMu.Unlock()
		if cb != nil {
			cb()
		}
	}
	return !stillBroken
}
