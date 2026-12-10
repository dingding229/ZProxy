// Package manager 负责 Agent 侧入站配置差异计算、热更新、重建与 applied.json 持久化。
package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/agent/decoy"
	"zproxy/internal/agent/forward"
	"zproxy/internal/agent/geodata"
	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/snell"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/core"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/core/outbound/direct"
	obmgr "zproxy/internal/core/outbound/manager"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

type certUpdater interface {
	UpdateCertificate(certPEM, keyPEM string) error
}

type managedInbound struct {
	spec    wire.InboundSpec
	inbound core.Inbound
}

type Manager struct {
	dataDir     string
	appliedPath string
	log         *slog.Logger

	outbound  *direct.Outbound
	outbounds *obmgr.Manager
	geoCache  *geodata.Cache
	stats     *stats.Stats
	tracker   *tracker.Tracker
	router    *router.Router
	nftMgr    *nft.Manager
	snellMgr  *snell.Manager
	decoyMgr  *decoy.Manager
	forwards  *forward.Manager
	accessLog *accesslog.Logger
	fdStore   *upgrade.FDStore

	mu           sync.Mutex
	inbounds     map[string]*managedInbound
	lastRouting  *wire.RoutingSpec
	lastGeoData  *wire.GeoDataSpec
	lastDNS      []string
	lastApplyRes wire.ConfigResult
	hasApplyRes  bool
	revision     atomic.Int64
}

func New(dataDir string, log *slog.Logger) *Manager {
	out := direct.New(direct.Config{BlockPrivateIP: true})
	om := obmgr.New(out, log)
	st := stats.New()
	tr := tracker.New()
	rt := router.New(out, tr, st, log)
	rt.SetOutboundResolver(om)

	nftMgr := nft.New(log)
	snellMgr := snell.NewManager(dataDir, snell.BinPaths{
		V5: "/usr/local/bin/snell-server-v5",
		V6: "/usr/local/bin/snell-server-v6",
	}, nftMgr, st, log)

	return &Manager{
		dataDir:     dataDir,
		appliedPath: filepath.Join(dataDir, "applied.json"),
		log:         log,
		outbound:    out,
		outbounds:   om,
		stats:       st,
		tracker:     tr,
		router:      rt,
		nftMgr:      nftMgr,
		snellMgr:    snellMgr,
		decoyMgr:    decoy.NewManager(log),
		forwards:    forward.NewManager(tr, log),
		inbounds:    make(map[string]*managedInbound),
	}
}

// SetAccessLogger 绑定连接级访问日志记录器（通过 tracker.SetOnClose 覆盖所有内置/Xray/Hysteria2 引擎，并注入 Snell 审计器）。
func (m *Manager) SetAccessLogger(al *accesslog.Logger) {
	m.mu.Lock()
	m.accessLog = al
	sm := m.snellMgr
	m.mu.Unlock()
	if al != nil {
		m.tracker.SetOnClose(al.Log)
	} else {
		m.tracker.SetOnClose(nil)
	}
	if sm != nil {
		sm.SetAccessLogger(al)
	}
}

// QueryAccessLog 在本地 JSONL 访问日志上执行按用户筛选或按注册域/按天聚合查询（NF3 / ALS1）。
func (m *Manager) QueryAccessLog(ctx context.Context, req wire.AccessLogQuery) wire.AccessLogQueryResp {
	m.mu.Lock()
	al := m.accessLog
	m.mu.Unlock()
	if al == nil {
		switch req.GroupBy {
		case "domain":
			return wire.AccessLogQueryResp{Domains: []wire.AccessLogDomainAgg{}}
		case "day":
			return wire.AccessLogQueryResp{Days: []wire.AccessLogDayAgg{}}
		default:
			return wire.AccessLogQueryResp{Entries: []wire.AccessLogEntry{}}
		}
	}
	return al.Query(ctx, req)
}

// AccessLogStats 返回本地访问日志目录占用字节数与天数（内部带 10 分钟缓存，ALS1）。
func (m *Manager) AccessLogStats() (uint64, int) {
	m.mu.Lock()
	al := m.accessLog
	m.mu.Unlock()
	if al == nil {
		return 0, 0
	}
	return al.DiskStats()
}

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

// SetOnRuntimeWarnChange 注册运行期告警变化回调（如 Snell 连续启动失败或审计降级），用于实时上报主控。
func (m *Manager) SetOnRuntimeWarnChange(fn func()) {
	if m.snellMgr != nil {
		m.snellMgr.SetOnRuntimeWarnChange(fn)
	}
}

// CurrentConfigResult 返回最近一次配置应用结果叠加当前运行期告警后的快照（用于运行期告警上报与清除）。
func (m *Manager) CurrentConfigResult() (wire.ConfigResult, bool) {
	m.mu.Lock()
	if !m.hasApplyRes {
		m.mu.Unlock()
		return wire.ConfigResult{}, false
	}
	res := m.lastApplyRes
	baseErrs := append([]wire.InboundError(nil), m.lastApplyRes.Errors...)
	sm := m.snellMgr
	m.mu.Unlock()

	if sm != nil {
		if rtWarns := sm.RuntimeWarnings(); len(rtWarns) > 0 {
			baseErrs = append(baseErrs, rtWarns...)
		}
	}
	res.Errors = baseErrs
	return res, true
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

func (m *Manager) Stats() *stats.Stats         { return m.stats }
func (m *Manager) Tracker() *tracker.Tracker   { return m.tracker }
func (m *Manager) Forwards() *forward.Manager  { return m.forwards }
func (m *Manager) Revision() int64             { return m.revision.Load() }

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

// PrepareSwitchover 在拉起新进程前关闭不支持 FD 传递且不启用 SO_REUSEPORT 的入站（如 Hysteria2 QUIC/UDP），
// 使新进程能立即绑定该端口；若切换失败，可调用 RecoverSwitchover 恢复。
func (m *Manager) PrepareSwitchover() {
	m.mu.Lock()
	var toClose []core.Inbound
	for tag, cur := range m.inbounds {
		_, isExporter := cur.inbound.(fdpass.Exporter)
		_, isStopper := cur.inbound.(fdpass.AcceptStopper)
		if !isExporter && !isStopper {
			toClose = append(toClose, cur.inbound)
			delete(m.inbounds, tag)
		}
	}
	m.mu.Unlock()

	type switchoverPreparer interface {
		PrepareSwitchover() error
	}
	for _, inb := range toClose {
		if prep, ok := inb.(switchoverPreparer); ok {
			_ = prep.PrepareSwitchover()
		} else {
			_ = inb.Close()
		}
	}
}

// RecoverSwitchover 在平滑切换失败后重新加载 applied.json，恢复 PrepareSwitchover 关闭的入站。
func (m *Manager) RecoverSwitchover(ctx context.Context) {
	if err := m.LoadApplied(ctx); err != nil {
		m.log.Warn("recover switchover failed", "err", err)
	}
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
	for _, inb := range inbounds {
		if stopper, ok := inb.(fdpass.AcceptStopper); ok {
			if err := stopper.StopAccepting(); err != nil {
				m.log.Warn("inbound stop accepting failed", "err", err)
			}
		} else {
			_ = inb.Close()
		}
	}
}

// CloseAfterUpgrade 在平滑升级排空完成后关闭剩余资源，但不停止 Snell 子进程、不清理 nftables 规则（均已由新进程接管）。
func (m *Manager) CloseAfterUpgrade() {
	m.mu.Lock()
	inbounds := make([]core.Inbound, 0, len(m.inbounds))
	for tag, cur := range m.inbounds {
		inbounds = append(inbounds, cur.inbound)
		delete(m.inbounds, tag)
	}
	sm := m.snellMgr
	dm := m.decoyMgr
	fm := m.forwards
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
	for _, inb := range inbounds {
		_ = inb.Close()
	}
}

// LoadApplied 在启动时从 DataDir/applied.json 恢复上次已应用的配置。
func (m *Manager) LoadApplied(ctx context.Context) error {
	b, err := os.ReadFile(m.appliedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("manager: read applied.json: %w", err)
	}
	var cfg wire.ConfigApply
	if err := json.Unmarshal(b, &cfg); err != nil {
		return fmt.Errorf("manager: parse applied.json: %w", err)
	}
	res := m.Apply(ctx, cfg)
	if !res.OK {
		m.log.Warn("restored applied.json with inbound errors", "revision", cfg.Revision, "errors", len(res.Errors))
	} else {
		m.log.Info("restored applied.json", "revision", cfg.Revision, "inbounds", len(cfg.Inbounds))
	}
	return nil
}

// Apply 计算期望配置与当前状态的差异，按需新增、关闭、热更新用户或重建入站。
func (m *Manager) Apply(ctx context.Context, cfg wire.ConfigApply) wire.ConfigResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.outbound.UpdateConfig(direct.Config{
		DisableIPv6:    cfg.Outbound.DisableIPv6,
		BlockPrivateIP: cfg.Outbound.BlockPrivateIP,
		DNS:            cfg.Outbound.DNS,
	})

	// 0. 同步 Reality「偷自己」本机诱饵站点，并将对应入站的 Reality.Dest 重写为本机回环地址。
	effectiveInbounds, decoyErrs := m.prepareDecoyInbounds(cfg.Inbounds)

	desired := make(map[string]wire.InboundSpec, len(effectiveInbounds))
	accessTags := make(map[string]bool)
	var snellSpecs []wire.InboundSpec
	for _, spec := range effectiveInbounds {
		if spec.AccessLog {
			accessTags[spec.Tag] = true
		}
		if spec.Protocol == wire.ProtoSnell {
			snellSpecs = append(snellSpecs, spec)
			continue
		}
		desired[spec.Tag] = spec
	}
	if m.accessLog != nil {
		m.accessLog.SetConfig(accessTags, cfg.Log.AccessLogKeepDays)
	}
	if m.router != nil {
		m.router.SetAccessLogInbounds(accessTags)
	}

	// 1. 关闭已删除的入站
	for tag, cur := range m.inbounds {
		if _, ok := desired[tag]; !ok {
			if err := cur.inbound.Close(); err != nil {
				m.log.Warn("close removed inbound failed", "inbound", tag, "err", err)
			}
			m.tracker.KillUsersNotIn(tag, nil)
			m.router.RemoveInboundLimits(tag)
			delete(m.inbounds, tag)
		}
	}

	var errs []wire.InboundError
	hasFatalErr := false
	if len(decoyErrs) > 0 {
		hasFatalErr = true
		errs = append(errs, decoyErrs...)
	}

	// 2. 新增、热更新或重建入站
	for _, spec := range effectiveInbounds {
		if spec.Protocol == wire.ProtoSnell {
			continue
		}
		cur, exists := m.inbounds[spec.Tag]
		if exists && sameNonUserSpec(cur.spec, spec) {
			if !sameUsers(cur.spec.Users, spec.Users) {
				if err := m.hotUpdateInboundUsersLocked(cur, spec); err != nil {
					hasFatalErr = true
					errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
					continue
				}
				cur.spec = spec
			}
			continue
		}

		// Hysteria2 仅证书变更时直接热替换，不重建 listener
		if exists && onlyHysteria2CertChanged(cur.spec, spec) {
			if cu, ok := cur.inbound.(certUpdater); ok {
				var hs wire.Hysteria2Settings
				if err := json.Unmarshal(spec.Settings, &hs); err == nil {
					if err := cu.UpdateCertificate(hs.CertPEM, hs.KeyPEM); err != nil {
						hasFatalErr = true
						errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
						continue
					}
					if !sameUsers(cur.spec.Users, spec.Users) {
						if err := m.hotUpdateInboundUsersLocked(cur, spec); err != nil {
							hasFatalErr = true
							errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
							continue
						}
					}
					cur.spec = spec
					continue
				}
			}
		}

		// 非用户字段有变更：先关闭旧入站再启动新的
		if exists {
			if err := cur.inbound.Close(); err != nil {
				m.log.Warn("close inbound before rebuild failed", "inbound", spec.Tag, "err", err)
			}
			m.tracker.KillUsersNotIn(spec.Tag, nil)
			m.router.RemoveInboundLimits(spec.Tag)
			delete(m.inbounds, spec.Tag)
		}

		inb, err := m.startInboundWithRetry(ctx, spec)
		if err != nil {
			hasFatalErr = true
			errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
			continue
		}
		m.router.UpdateInboundLimits(spec.Tag, toCoreUsers(spec.Users))
		m.inbounds[spec.Tag] = &managedInbound{
			spec:    spec,
			inbound: inb,
		}
	}

	// 2.5 同步 Snell 外部子进程入站及其 nftables 端口计数
	if m.snellMgr != nil {
		snellFatals, snellWarns := m.snellMgr.Apply(ctx, snellSpecs)
		if len(snellFatals) > 0 {
			hasFatalErr = true
			errs = append(errs, snellFatals...)
		}
		if len(snellWarns) > 0 {
			errs = append(errs, snellWarns...)
		}
	}

	// 3. 同步 Hysteria2 端口跳跃 nftables 规则（无 nft 或无权限时报告 warning，不影响入站运行）
	if m.nftMgr != nil {
		hops := collectPortHops(m.inbounds)
		if err := m.nftMgr.SyncPortHops(ctx, hops); err != nil {
			m.log.Warn("sync nft port hops failed", "err", err)
			for _, h := range hops {
				errs = append(errs, wire.InboundError{
					Tag:   h.Tag,
					Error: fmt.Sprintf("warning: port hopping unavailable: %v", err),
				})
			}
		}
	}

	// 4. 同步端口转发规则（F1）
	if m.forwards != nil {
		if fwdErrs := m.forwards.Apply(ctx, cfg.Forwards, cfg.Outbound); len(fwdErrs) > 0 {
			hasFatalErr = true
			errs = append(errs, fwdErrs...)
		}
	}

	// 5. 同步自定义出站与路由分流（E2）
	if m.outbounds != nil {
		if obErrs := m.outbounds.Apply(cfg.Outbounds, cfg.Outbound); len(obErrs) > 0 {
			hasFatalErr = true
			errs = append(errs, obErrs...)
		}
	}
	m.lastRouting = cfg.Routing
	m.lastGeoData = cfg.GeoData
	m.lastDNS = append([]string(nil), cfg.Outbound.DNS...)
	if rErrs, rFatal := m.compileAndSwapRoutingLocked(ctx); len(rErrs) > 0 {
		if rFatal {
			hasFatalErr = true
		}
		errs = append(errs, rErrs...)
	}

	m.revision.Store(cfg.Revision)

	if err := m.saveApplied(cfg); err != nil {
		m.log.Warn("persist applied.json failed", "err", err)
	}

	res := wire.ConfigResult{
		Revision: cfg.Revision,
		OK:       !hasFatalErr,
		Errors:   errs,
	}
	m.lastApplyRes = wire.ConfigResult{
		Revision: res.Revision,
		OK:       res.OK,
		Errors:   append([]wire.InboundError(nil), res.Errors...),
	}
	m.hasApplyRes = true
	if m.snellMgr != nil {
		if rtWarns := m.snellMgr.RuntimeWarnings(); len(rtWarns) > 0 {
			res.Errors = append(res.Errors, rtWarns...)
		}
	}
	return res
}

func (m *Manager) hotUpdateInboundUsersLocked(cur *managedInbound, spec wire.InboundSpec) error {
	coreUsers := toCoreUsers(spec.Users)
	if stlsUpdater, ok := cur.inbound.(shadowTLSUserUpdater); ok {
		if err := stlsUpdater.UpdateShadowTLSUsers(spec.Users); err != nil {
			return err
		}
	} else if err := cur.inbound.UpdateUsers(coreUsers); err != nil {
		return err
	}
	m.router.UpdateInboundLimits(spec.Tag, coreUsers)
	allowed := make(map[int64]bool, len(spec.Users))
	for _, u := range spec.Users {
		allowed[u.ID] = true
	}
	m.tracker.KillUsersNotIn(spec.Tag, allowed)
	return nil
}

func (m *Manager) startInboundWithRetry(ctx context.Context, spec wire.InboundSpec) (core.Inbound, error) {
	inbCfg := core.InboundConfig{
		Tag:      spec.Tag,
		Protocol: spec.Protocol,
		Listen:   spec.Listen,
		Port:     spec.Port,
		Settings: spec.Settings,
		Users:    toCoreUsers(spec.Users),
	}
	env := core.Env{
		Handler: m.router,
		Logger:  m.log,
	}

	if stlsCfg, perUser, ok := extractShadowTLSSpec(spec); ok {
		var lastErr error
		for attempt := 0; attempt < 5; attempt++ {
			var inb core.Inbound
			var err error
			if perUser {
				inb, err = startShadowTLSPerUserInbound(ctx, spec, stlsCfg, env)
			} else {
				inb, err = startShadowTLSSingleInbound(ctx, spec, stlsCfg, env, m.fdStore)
			}
			if err == nil {
				return inb, nil
			}
			lastErr = err
			if attempt < 4 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(100 * time.Millisecond):
				}
			}
		}
		return nil, lastErr
	}

	startCtx := fdpass.WithProvider(ctx, m.fdStore)
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		inb, err := core.NewInbound(inbCfg, env)
		if err != nil {
			return nil, err
		}
		if err := inb.Start(startCtx); err != nil {
			lastErr = err
			if attempt < 4 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(100 * time.Millisecond):
				}
			}
			continue
		}
		return inb, nil
	}
	return nil, lastErr
}

func (m *Manager) saveApplied(cfg wire.ConfigApply) error {
	if m.dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.appliedPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.appliedPath)
}

func (m *Manager) Close() {
	m.mu.Lock()
	inbounds := make([]core.Inbound, 0, len(m.inbounds))
	for tag, cur := range m.inbounds {
		inbounds = append(inbounds, cur.inbound)
		delete(m.inbounds, tag)
	}
	nm := m.nftMgr
	sm := m.snellMgr
	dm := m.decoyMgr
	fm := m.forwards
	om := m.outbounds
	m.mu.Unlock()

	if sm != nil {
		sm.Close()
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
	if nm != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = nm.Close(ctx)
		cancel()
	}
}

func onlyHysteria2CertChanged(a, b wire.InboundSpec) bool {
	if a.Tag != b.Tag || a.Protocol != wire.ProtoHysteria2 || b.Protocol != wire.ProtoHysteria2 ||
		a.Listen != b.Listen || a.Port != b.Port || a.AccessLog != b.AccessLog {
		return false
	}
	var sa, sb wire.Hysteria2Settings
	if err := json.Unmarshal(a.Settings, &sa); err != nil {
		return false
	}
	if err := json.Unmarshal(b.Settings, &sb); err != nil {
		return false
	}
	sa.CertPEM, sa.KeyPEM = "", ""
	sb.CertPEM, sb.KeyPEM = "", ""
	return sa == sb
}

func collectPortHops(inbounds map[string]*managedInbound) []nft.PortHopRule {
	var hops []nft.PortHopRule
	for _, cur := range inbounds {
		if cur.spec.Protocol != wire.ProtoHysteria2 {
			continue
		}
		var hs wire.Hysteria2Settings
		if err := json.Unmarshal(cur.spec.Settings, &hs); err != nil {
			continue
		}
		if hs.PortHopStart > 0 && hs.PortHopEnd >= hs.PortHopStart {
			hops = append(hops, nft.PortHopRule{
				Tag:        cur.spec.Tag,
				PortStart:  hs.PortHopStart,
				PortEnd:    hs.PortHopEnd,
				TargetPort: cur.spec.Port,
			})
		}
	}
	return hops
}

func sameNonUserSpec(a, b wire.InboundSpec) bool {
	if a.Tag != b.Tag || a.Protocol != b.Protocol || a.Listen != b.Listen || a.Port != b.Port || a.AccessLog != b.AccessLog {
		return false
	}
	return jsonBytesEqual(a.Settings, b.Settings)
}

func jsonBytesEqual(a, b []byte) bool {
	a = bytes.TrimSpace(a)
	b = bytes.TrimSpace(b)
	if bytes.Equal(a, b) {
		return true
	}
	var ca, cb bytes.Buffer
	if json.Compact(&ca, a) != nil || json.Compact(&cb, b) != nil {
		return false
	}
	return bytes.Equal(ca.Bytes(), cb.Bytes())
}

func sameUsers(a, b []wire.UserCred) bool {
	return reflect.DeepEqual(a, b)
}

func toCoreUsers(creds []wire.UserCred) []core.User {
	out := make([]core.User, 0, len(creds))
	for _, c := range creds {
		out = append(out, core.User{
			ID:          c.ID,
			Name:        c.Name,
			Username:    c.Username,
			Password:    c.Password,
			UUID:        c.UUID,
			Key:         c.Key,
			PSK:         c.PSK,
			Port:        c.Port,
			RateUpBps:   c.RateUpBps,
			RateDownBps: c.RateDownBps,
			MaxConns:    c.MaxConns,
		})
	}
	return out
}
