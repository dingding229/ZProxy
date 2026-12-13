package snell

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/shadowtls"
	"zproxy/internal/wire"
)

type auditBinCacheKey struct {
	ver  int
	path string
}

type auditBinCacheVal struct {
	path string
	err  error
}

// Apply 按期望状态对 Snell 入站执行差异更新，并同步 nftables 端口计数器。
// 返回值 fatalErrs 表示无法启动的入站错误（例如缺少 snell-server 二进制）；
// warnings 表示非致命告警（例如缺少 nft 或无权限，Snell 仍正常运行但流量不统计）。
func (m *Manager) Apply(ctx context.Context, specs []wire.InboundSpec) (fatalErrs []wire.InboundError, warnings []wire.InboundError) {
	// 先采集一次当前仍在运行端口的流量增量，避免被移除用户的尾部流量丢失。
	m.CollectTraffic(ctx)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil
	}
	bins := m.bins
	auditBinDir := m.auditBinDir
	auditWorkDir := m.auditWorkDir
	if auditWorkDir == "" {
		auditWorkDir = DeriveAuditWorkDir(m.dataDir)
	}
	nm := m.nftMgr
	existingInternalPorts := make(map[procKey]int, len(m.procs))
	for k, p := range m.procs {
		ps := p.getSpec()
		if ps.shadowTLS != nil && ps.internalPort > 0 {
			existingInternalPorts[k] = ps.internalPort
		}
	}
	m.mu.Unlock()

	desired, activeTags, buildFatals, buildWarns := m.buildDesiredProcs(specs, bins, auditBinDir, auditWorkDir, existingInternalPorts)
	fatalErrs = append(fatalErrs, buildFatals...)
	warnings = append(warnings, buildWarns...)

	// 计算差异：待停止、待重启、待新增
	m.mu.Lock()
	toStop, toStart := m.diffProcsLocked(desired)
	m.mu.Unlock()

	// 先停止需要移除或重启的旧进程（确保端口释放后再拉起新进程）
	for _, p := range toStop {
		p.stop()
		ps := p.getSpec()
		m.clearRuntimeWarn(ps.key, true)
		removePIDRecord(ps.configPath)
		_ = os.Remove(ps.configPath)
		_ = os.Remove(m.subprocessLogPath(ps.key))
	}

	// 在启动已开启访问日志的 snell-server 前，先同步每用户 DNS 代理、inet zproxy_audit nft 规则与 conntrack 监听。
	warnings = append(warnings, m.syncAuditBindings(ctx, desired, activeTags)...)

	// 启动新增或变更的进程（优先认领升级遗留且配置未变的运行中子进程）
	fatalErrs = append(fatalErrs, m.startOrAdoptProcs(ctx, toStart, auditWorkDir)...)

	// 兜底扫描全部 snell / auditWorkDir 下的遗留 .pid 记录（包含整个入站被删除的残留），确保无孤儿 snell 进程占端口。
	m.cleanupOrphanPIDsAll(auditWorkDir, desired)

	// 同步 ShadowTLS v3 外层监听（按用户端口与本机 snell-server 回环端口一一对应）
	if stlsErrs := m.syncShadowTLSServers(ctx, desired); len(stlsErrs) > 0 {
		fatalErrs = append(fatalErrs, stlsErrs...)
	}

	// 更新端口归属表并同步 nftables 端口计数器与限速规则
	warnings = append(warnings, m.syncPortCountersAndRules(ctx, nm, activeTags)...)

	return fatalErrs, warnings
}

func (m *Manager) buildDesiredProcs(
	specs []wire.InboundSpec,
	bins BinPaths,
	auditBinDir, auditWorkDir string,
	existingInternalPorts map[procKey]int,
) (desired map[procKey]desiredProc, activeTags []string, fatalErrs []wire.InboundError, warnings []wire.InboundError) {
	desired = make(map[procKey]desiredProc)
	activeTags = make([]string, 0, len(specs))
	auditBinCache := make(map[auditBinCacheKey]auditBinCacheVal)

	for _, spec := range specs {
		if !validSnellTagRegexp.MatchString(spec.Tag) {
			fatalErrs = append(fatalErrs, wire.InboundError{
				Tag:   spec.Tag,
				Error: fmt.Sprintf("snell: invalid inbound tag %q", spec.Tag),
			})
			continue
		}
		var ss wire.SnellSettings
		if err := json.Unmarshal(spec.Settings, &ss); err != nil {
			fatalErrs = append(fatalErrs, wire.InboundError{
				Tag:   spec.Tag,
				Error: fmt.Sprintf("snell: parse settings: %v", err),
			})
			continue
		}
		ver := ss.Version
		if ver == 0 {
			ver = 6
		}
		binPath, err := resolveBinary(ver, bins)
		if err != nil {
			fatalErrs = append(fatalErrs, wire.InboundError{
				Tag:   spec.Tag,
				Error: err.Error(),
			})
			continue
		}

		activeTags = append(activeTags, spec.Tag)
		auditExecBin, auditBinFallbackErr, auditWarn := m.resolveAuditExecBin(spec, ver, binPath, auditBinDir, auditWorkDir, auditBinCache)
		if auditWarn != nil {
			warnings = append(warnings, *auditWarn)
		}

		var stlsCfg *wire.ShadowTLSSettings
		if ss.ShadowTLS != nil && ss.ShadowTLS.Enabled {
			cp := *ss.ShadowTLS
			stlsCfg = &cp
		}

		for _, u := range spec.Users {
			dp, userFatal, userWarn, ok := m.buildUserDesiredProc(spec, ss, u, binPath, auditExecBin, auditWorkDir, auditBinFallbackErr, stlsCfg, existingInternalPorts)
			if userFatal != nil {
				fatalErrs = append(fatalErrs, *userFatal)
			}
			if userWarn != nil {
				warnings = append(warnings, *userWarn)
			}
			if ok {
				dp.glibcLoader = bins.GlibcLoader
				dp.glibcLibDir = bins.GlibcLibDir
				desired[dp.key] = dp
			}
		}
	}
	return desired, activeTags, fatalErrs, warnings
}

func (m *Manager) resolveAuditExecBin(
	spec wire.InboundSpec,
	ver int,
	binPath, auditBinDir, auditWorkDir string,
	cache map[auditBinCacheKey]auditBinCacheVal,
) (string, error, *wire.InboundError) {
	if !spec.AccessLog || m.audit == nil {
		return binPath, nil, nil
	}
	if werr := ensureSafeRootDir(auditWorkDir, 0o711); werr != nil {
		m.log.Warn("audit work dir failed safety check; falling back to non-audit mode",
			"inbound", spec.Tag, "audit_work_dir", auditWorkDir, "err", werr)
		return binPath, werr, &wire.InboundError{
			Tag:   spec.Tag,
			Error: fmt.Sprintf("warning: snell audit work dir unavailable (%v); fell back to non-audit mode", werr),
		}
	}
	ck := auditBinCacheKey{ver: ver, path: binPath}
	cv, ok := cache[ck]
	if !ok {
		dst, copied, perr := prepareAuditBinary(binPath, ver, auditBinDir)
		if perr != nil {
			cv = auditBinCacheVal{err: perr}
			m.log.Warn("prepare audit-executable snell binary failed; falling back to non-audit mode",
				"inbound", spec.Tag, "src", binPath, "audit_bin_dir", auditBinDir, "err", perr)
		} else {
			cv = auditBinCacheVal{path: dst}
			if copied {
				m.log.Info("copied snell-server binary for audit UID execution",
					"inbound", spec.Tag, "src", binPath, "dst", dst)
			}
		}
		cache[ck] = cv
	}
	if cv.err != nil {
		return binPath, cv.err, &wire.InboundError{
			Tag:   spec.Tag,
			Error: fmt.Sprintf("warning: snell audit binary unavailable (%v); fell back to non-audit mode", cv.err),
		}
	}
	return cv.path, nil, nil
}

func (m *Manager) buildUserDesiredProc(
	spec wire.InboundSpec,
	ss wire.SnellSettings,
	u wire.UserCred,
	binPath, auditExecBin, auditWorkDir string,
	auditBinFallbackErr error,
	stlsCfg *wire.ShadowTLSSettings,
	existingInternalPorts map[procKey]int,
) (desiredProc, *wire.InboundError, *wire.InboundError, bool) {
	if u.Port <= 0 || u.PSK == "" {
		return desiredProc{}, nil, nil, false
	}
	if stlsCfg != nil && u.ShadowTLSPass == "" {
		return desiredProc{}, nil, nil, false
	}
	key := procKey{tag: spec.Tag, userID: u.ID}
	var auditSlot AuditSlot
	var auditDNS string
	var userWarn *wire.InboundError
	if spec.AccessLog && m.audit != nil && auditBinFallbackErr == nil {
		slot, err := m.audit.AllocateSlot(spec.Tag, u.ID)
		if err != nil {
			userWarn = &wire.InboundError{
				Tag:   spec.Tag,
				Error: fmt.Sprintf("warning: snell audit slot allocation failed: %v", err),
			}
		} else {
			auditSlot = slot
			auditDNS = slot.DNSIP
		}
	}
	listenAddr := spec.Listen
	snellPort := u.Port
	snellSettings := ss
	internalPort := 0
	if stlsCfg != nil {
		internalPort = existingInternalPorts[key]
		if internalPort <= 0 {
			internalPort = m.discoverAdoptedLoopbackPort(spec.Tag, u.ID, auditWorkDir)
		}
		if internalPort <= 0 {
			p, err := shadowtls.AllocLoopbackPort()
			if err != nil {
				return desiredProc{}, &wire.InboundError{
					Tag:   spec.Tag,
					Error: fmt.Sprintf("snell shadowtls alloc loopback port for user %d: %v", u.ID, err),
				}, userWarn, false
			}
			internalPort = p
		}
		listenAddr = "127.0.0.1"
		snellPort = internalPort
		snellSettings.IPv6 = false
	}
	plainCfgText := RenderConfigWithDNS(listenAddr, snellPort, u.PSK, snellSettings, "")
	plainCfgPath := filepath.Join(m.dataDir, "snell", spec.Tag, fmt.Sprintf("user-%d.conf", u.ID))
	cfgText := plainCfgText
	cfgPath := plainCfgPath
	procBinPath := binPath
	auditFlag := "0"
	if auditSlot.Slot > 0 {
		cfgText = RenderConfigWithDNS(listenAddr, snellPort, u.PSK, snellSettings, auditDNS)
		procBinPath = auditExecBin
		auditFlag = fmt.Sprintf("1:%d", auditSlot.UID)
		cfgPath = filepath.Join(auditWorkDir, spec.Tag, fmt.Sprintf("u-%d", u.ID), fmt.Sprintf("user-%d.conf", u.ID))
	}
	h := sha256.Sum256([]byte(procBinPath + "\x00" + auditFlag + "\x00" + cfgText))
	stlsUserName := u.Name
	if stlsUserName == "" {
		stlsUserName = strconv.FormatInt(u.ID, 10)
	}
	return desiredProc{
		key:             key,
		port:            u.Port,
		psk:             u.PSK,
		binPath:         procBinPath,
		configText:      cfgText,
		configPath:      cfgPath,
		hash:            h,
		rateUpBps:       u.RateUpBps,
		rateDownBps:     u.RateDownBps,
		maxConns:        u.MaxConns,
		auditEnabled:    auditSlot.Slot > 0,
		auditUID:        auditSlot.UID,
		auditGID:        auditSlot.GID,
		auditSlot:       auditSlot,
		plainConfigText: plainCfgText,
		plainConfigPath: plainCfgPath,
		shadowTLS:       stlsCfg,
		shadowTLSListen: spec.Listen,
		shadowTLSUser:   stlsUserName,
		shadowTLSPass:   u.ShadowTLSPass,
		internalPort:    internalPort,
	}, nil, userWarn, true
}

func (m *Manager) diffProcsLocked(desired map[procKey]desiredProc) (toStop []*userProc, toStart []desiredProc) {
	queued := make(map[procKey]struct{})
	for k, cur := range m.procs {
		want, ok := desired[k]
		if !ok {
			toStop = append(toStop, cur)
			delete(m.procs, k)
			continue
		}
		curSpec := cur.getSpec()
		if curSpec.hash != want.hash {
			if curSpec.auditEnabled != want.auditEnabled {
				m.log.Info("restarting snell-server subprocess due to access_log toggle",
					"inbound", want.key.tag, "user_id", want.key.userID,
					"access_log_before", curSpec.auditEnabled, "access_log_after", want.auditEnabled)
			}
			toStop = append(toStop, cur)
			delete(m.procs, k)
			toStart = append(toStart, want)
			queued[k] = struct{}{}
		} else {
			// 限速、并发上限与 ShadowTLS 外部端口/参数变更无需重启 snell-server 子进程，
			// 原地更新供后续 ListeningPorts / PortGuard / IPBlock / nftables 同步使用。
			cur.updateSpec(func(s *desiredProc) {
				s.port = want.port
				s.rateUpBps = want.rateUpBps
				s.rateDownBps = want.rateDownBps
				s.maxConns = want.maxConns
				s.shadowTLS = want.shadowTLS
				s.shadowTLSListen = want.shadowTLSListen
				s.shadowTLSUser = want.shadowTLSUser
				s.shadowTLSPass = want.shadowTLSPass
			})
		}
	}
	for k, want := range desired {
		if _, exists := m.procs[k]; !exists {
			if _, dup := queued[k]; !dup {
				toStart = append(toStart, want)
			}
		}
	}
	return toStop, toStart
}

func (m *Manager) syncAuditBindings(ctx context.Context, desired map[procKey]desiredProc, activeTags []string) []wire.InboundError {
	if m.audit == nil {
		return nil
	}
	activeAudit := make([]auditUserBinding, 0)
	for _, dp := range desired {
		if dp.auditEnabled {
			activeAudit = append(activeAudit, auditUserBinding{
				Tag:    dp.key.tag,
				UserID: dp.key.userID,
				Slot:   dp.auditSlot,
			})
		}
	}
	auditWarns := m.audit.Sync(ctx, activeAudit)
	if len(auditWarns) == 0 {
		return nil
	}
	var out []wire.InboundError
	for _, w := range auditWarns {
		for _, tag := range activeTags {
			out = append(out, wire.InboundError{
				Tag:   tag,
				Error: "warning: " + w,
			})
		}
	}
	return out
}

func (m *Manager) startOrAdoptProcs(ctx context.Context, toStart []desiredProc, auditWorkDir string) []wire.InboundError {
	var fatalErrs []wire.InboundError
	for _, dp := range toStart {
		// 先清理该用户在其他路径（非审计/新审计/旧版 DataDir 内审计路径）上的遗留子进程，
		// 避免切换 access_log 或升级 Agent 后旧 root snell 进程继续占着端口不受管理。
		m.cleanupAlternateUserProcs(dp, auditWorkDir)

		wantHash := hex.EncodeToString(dp.hash[:])
		if rec, ok := readPIDRecord(dp.configPath); ok {
			recBin := rec.BinPath
			if recBin == "" {
				recBin = dp.binPath
			}
			if verifyProcess(rec.PID, recBin, dp.configPath) {
				if recBin == dp.binPath && rec.Hash == wantHash {
					// FA-C-08：子进程生命周期绑定 m.runCtx（与 restartOneProc / shadowtls 一致），避免调用方短 ctx 提前终止子进程。
					proc := m.adoptProc(m.runCtx, dp, rec.PID)
					m.mu.Lock()
					if m.closed {
						m.mu.Unlock()
						proc.stop()
						continue
					}
					m.procs[dp.key] = proc
					m.mu.Unlock()
					continue
				}
				// 配置或二进制路径已变化：先优雅停止旧遗留进程再重启
				m.log.Info("stopping stale adopted snell-server due to config change",
					"inbound", dp.key.tag, "user_id", dp.key.userID, "pid", rec.PID)
				stopPIDGracefully(rec.PID)
			}
			removePIDRecord(dp.configPath)
		}

		if err := writeConfigFileForSpec(dp); err != nil {
			fatalErrs = append(fatalErrs, wire.InboundError{
				Tag:   dp.key.tag,
				Error: fmt.Sprintf("snell: write config for user %d: %v", dp.key.userID, err),
			})
			continue
		}
		proc := m.startProc(m.runCtx, dp)
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			proc.stop()
			continue
		}
		m.procs[dp.key] = proc
		m.mu.Unlock()
	}
	return fatalErrs
}

func (m *Manager) syncPortCountersAndRules(ctx context.Context, nm *nft.Manager, activeTags []string) []wire.InboundError {
	// 更新端口归属表并同步 nftables 端口计数器与限速规则（启用 ShadowTLS 的用户流量由 Go 转发层精确计数，不走 nftables 避免重复计数与计入伪装流量）
	m.mu.Lock()
	newOwners := make(map[int]portOwner, len(m.procs))
	portRules := make([]nft.PortRule, 0, len(m.procs))
	newlyAdded := make([]int, 0)
	for _, p := range m.procs {
		ps := p.getSpec()
		if ps.shadowTLS != nil {
			continue
		}
		newOwners[ps.port] = portOwner{tag: ps.key.tag, userID: ps.key.userID}
		portRules = append(portRules, nft.PortRule{
			Port:        ps.port,
			RateUpBps:   ps.rateUpBps,
			RateDownBps: ps.rateDownBps,
			MaxConns:    ps.maxConns,
		})
		if _, had := m.portOwners[ps.port]; !had {
			newlyAdded = append(newlyAdded, ps.port)
		}
	}
	// 清理已下线端口的历史快照
	for oldPort := range m.prevCounter {
		if _, stillActive := newOwners[oldPort]; !stillActive {
			delete(m.prevCounter, oldPort)
		}
	}
	m.portOwners = newOwners
	m.mu.Unlock()

	sort.Slice(portRules, func(i, j int) bool { return portRules[i].Port < portRules[j].Port })

	if nm == nil {
		return nil
	}
	if err := nm.EnsurePortRules(ctx, portRules); err != nil {
		m.log.Warn("snell nft port counters unavailable; traffic will not be accounted", "err", err)
		m.mu.Lock()
		m.nftBroken = true
		m.mu.Unlock()
		var warnings []wire.InboundError
		for _, tag := range activeTags {
			warnings = append(warnings, wire.InboundError{
				Tag:   tag,
				Error: fmt.Sprintf("warning: snell traffic accounting unavailable: %v", err),
			})
		}
		return warnings
	}

	m.mu.Lock()
	m.nftBroken = false
	m.mu.Unlock()
	// 对新接入端口立即采集一次基线（若表在崩溃后残留旧计数器，不会重复计入历史字节）。
	if len(newlyAdded) > 0 {
		if cur, err := nm.ReadPortCounters(ctx); err == nil {
			m.mu.Lock()
			for _, p := range newlyAdded {
				if c, ok := cur[p]; ok {
					m.prevCounter[p] = c
				}
			}
			m.mu.Unlock()
		}
	}
	return nil
}

func (m *Manager) cleanupAlternateUserProcs(dp desiredProc, auditWorkDir string) {
	candidates := []string{
		filepath.Join(m.dataDir, "snell", dp.key.tag, fmt.Sprintf("user-%d.conf", dp.key.userID)),
		filepath.Join(auditWorkDir, dp.key.tag, fmt.Sprintf("u-%d", dp.key.userID), fmt.Sprintf("user-%d.conf", dp.key.userID)),
		filepath.Join(m.dataDir, "snell", dp.key.tag, fmt.Sprintf("u-%d", dp.key.userID), fmt.Sprintf("user-%d.conf", dp.key.userID)),
	}
	wantClean := filepath.Clean(dp.configPath)
	for _, alt := range candidates {
		if filepath.Clean(alt) == wantClean {
			continue
		}
		rec, ok := readPIDRecord(alt)
		if !ok {
			continue
		}
		recBin := rec.BinPath
		if recBin == "" {
			recBin = dp.binPath
		}
		if rec.PID > 0 && verifyProcess(rec.PID, recBin, alt) {
			m.log.Info("stopping stale snell-server from alternate config path",
				"inbound", dp.key.tag, "user_id", dp.key.userID, "pid", rec.PID, "old_config", alt, "new_config", dp.configPath)
			stopPIDGracefully(rec.PID)
		}
		removePIDRecord(alt)
		_ = os.Remove(alt)
	}
}

func (m *Manager) discoverAdoptedLoopbackPort(tag string, userID int64, auditWorkDir string) int {
	candidates := []string{
		filepath.Join(m.dataDir, "snell", tag, fmt.Sprintf("user-%d.conf", userID)),
	}
	if auditWorkDir != "" {
		candidates = append(candidates, filepath.Join(auditWorkDir, tag, fmt.Sprintf("u-%d", userID), fmt.Sprintf("user-%d.conf", userID)))
	}
	for _, cfgPath := range candidates {
		rec, ok := readPIDRecord(cfgPath)
		if !ok || rec.PID <= 0 || rec.BinPath == "" || !verifyProcess(rec.PID, rec.BinPath, cfgPath) {
			continue
		}
		if port := parseLoopbackPortFromConf(cfgPath); port > 0 {
			return port
		}
	}
	return 0
}

func parseLoopbackPortFromConf(cfgPath string) int {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "listen") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx < 0 {
			continue
		}
		val := strings.TrimSpace(line[idx+1:])
		if !strings.HasPrefix(val, "127.0.0.1:") {
			continue
		}
		p, err := strconv.Atoi(strings.TrimPrefix(val, "127.0.0.1:"))
		if err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 0
}

func (m *Manager) cleanupOrphanPIDsAll(auditWorkDir string, desired map[procKey]desiredProc) {
	desiredCfg := make(map[string]struct{}, len(desired))
	for _, dp := range desired {
		desiredCfg[filepath.Clean(dp.configPath)] = struct{}{}
	}
	// 同时保留所有当前受管运行中进程的实际 configPath（例如审计降级后运行在 plainConfigPath 的进程），
	// 避免后续无关 Apply() 误杀存活的降级 snell-server。
	m.mu.Lock()
	for _, p := range m.procs {
		if cp := p.getSpec().configPath; cp != "" {
			desiredCfg[filepath.Clean(cp)] = struct{}{}
		}
	}
	m.mu.Unlock()
	scanRoots := []string{
		filepath.Join(m.dataDir, "snell"),
		auditWorkDir,
	}
	for _, root := range scanRoots {
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(p) != ".pid" {
				return nil
			}
			cfgPath := filepath.Clean(p[:len(p)-len(".pid")] + ".conf")
			if _, active := desiredCfg[cfgPath]; active {
				return nil
			}
			rec, ok := readPIDRecord(cfgPath)
			if !ok {
				_ = os.Remove(p)
				return nil
			}
			if rec.PID > 0 && rec.BinPath != "" && verifyProcess(rec.PID, rec.BinPath, cfgPath) {
				m.log.Info("stopping orphaned snell-server subprocess",
					"pid", rec.PID, "config", cfgPath)
				stopPIDGracefully(rec.PID)
			}
			removePIDRecord(cfgPath)
			return nil
		})
	}
}
