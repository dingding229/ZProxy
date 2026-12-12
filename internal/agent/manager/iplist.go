package manager

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/wire"
)

const (
	ipListDownloadTimeout    = 30 * time.Second
	ipListNFTSyncTimeout     = 30 * time.Second
	ipListMaxBodyBytes       = 32 << 20 // 32 MiB 安全上限
	ipListDownloadInitBO     = 5 * time.Second
	ipListDownloadMaxBO      = 5 * time.Minute
	ipListMaxErrLen          = 300
)

type ipListDownloadCfg struct {
	masterURL string
	token     string
	client    *http.Client
}

func normalizedURLPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}

func sameOriginStrict(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		normalizedURLPort(a) == normalizedURLPort(b)
}

// SetIPListDownloadConfig 注入主控地址、认证令牌与 HTTP 客户端（与 /api/agent/ws 鉴权及 TLS 配置一致），用于下载名单正文。
// M35：克隆客户端并强制严格同源（scheme + host + port）重定向校验且禁止 HTTPS 降级，防止节点 Bearer 令牌随重定向泄露。
func (m *Manager) SetIPListDownloadConfig(masterURL, token string, hc *http.Client) {
	cleanURL := strings.TrimRight(strings.TrimSpace(masterURL), "/")
	if hc == nil {
		hc = &http.Client{Timeout: ipListDownloadTimeout}
	} else {
		cp := *hc
		hc = &cp
	}
	masterBase, _ := url.Parse(cleanURL)
	origCheck := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("iplist: stopped after 5 redirects")
		}
		if masterBase == nil || masterBase.Scheme == "" || masterBase.Host == "" {
			return errors.New("iplist: redirects disallowed without valid master origin")
		}
		if strings.EqualFold(masterBase.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("iplist: redirect HTTPS downgrade to %s rejected", req.URL.Scheme)
		}
		if !sameOriginStrict(masterBase, req.URL) {
			return fmt.Errorf("iplist: cross-origin redirect to %s://%s rejected (must match %s://%s)",
				req.URL.Scheme, req.URL.Host, masterBase.Scheme, masterBase.Host)
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}
	m.ipListStateMu.Lock()
	m.ipListDLCfg = ipListDownloadCfg{
		masterURL: cleanURL,
		token:     token,
		client:    hc,
	}
	m.ipListStateMu.Unlock()
}

// SetOnIPListStateChange 注册 IP 名单状态变化回调，用于立即向主控上报 ip_list.report。
func (m *Manager) SetOnIPListStateChange(fn func()) {
	m.ipListStateMu.Lock()
	m.onIPListStateChange = fn
	m.ipListStateMu.Unlock()
}

func (m *Manager) notifyIPListStateChange() {
	m.ipListStateMu.Lock()
	fn := m.onIPListStateChange
	m.ipListStateMu.Unlock()
	if fn != nil {
		go fn()
	}
}

func (m *Manager) ipListDir() string {
	if m.dataDir == "" {
		return ""
	}
	return filepath.Join(m.dataDir, "ip-lists")
}

// LoadIPLists 启动监听前从 <data_dir>/ip-lists/ 加载持久化的名单清单与正文，保证重启/断连期间照常生效。
func (m *Manager) LoadIPLists() error {
	dir := m.ipListDir()
	if dir == "" || m.ipBlocker == nil {
		return nil
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("iplist: read manifest: %w", err)
	}
	var manifest wire.IPListApply
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("iplist: decode manifest: %w", err)
	}

	var coreInputs []ipblock.IPListInput
	var nftItems []nft.IPListSyncItem
	for _, spec := range manifest.Lists {
		v4, v6, err := loadAndVerifyIPListFile(filepath.Join(dir, sanitizeSHA(spec.SHA256)+".txt"), spec)
		if err != nil {
			m.log.Warn("load persisted ip list body failed; skipping list until master resyncs",
				"list_id", spec.ID, "sha256", spec.SHA256, "err", err)
			continue
		}
		coreInputs = append(coreInputs, ipblock.IPListInput{
			ID:      spec.ID,
			SHA256:  spec.SHA256,
			Observe: spec.Observe,
			V4:      v4,
			V6:      v6,
		})
		nftItems = append(nftItems, nft.IPListSyncItem{
			ID:      spec.ID,
			SHA256:  spec.SHA256,
			Observe: spec.Observe,
			V4:      v4,
			V6:      v6,
		})
	}

	m.ipListStateMu.Lock()
	m.ipListAppliedRev = manifest.Revision
	m.ipListItems = nftItems
	m.ipListState = "ok"
	m.ipListErr = ""
	m.ipListStateMu.Unlock()

	m.ipBlocker.SetIPLists(coreInputs)
	return nil
}

func (m *Manager) startIPListWorker() {
	if m.ipBlocker == nil {
		return
	}
	workerCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.ipListWorkMu.Lock()
	m.ipListWorkerStop = cancel
	m.ipListWorkerDone = done
	if m.ipListWakeCh == nil {
		m.ipListWakeCh = make(chan struct{}, 1)
	}
	wakeCh := m.ipListWakeCh
	m.ipListWorkMu.Unlock()

	go func() {
		defer close(done)
		m.ipListWorkerLoop(workerCtx, wakeCh)
	}()
}

func (m *Manager) stopIPListWorker() {
	m.ipListWorkMu.Lock()
	stop := m.ipListWorkerStop
	done := m.ipListWorkerDone
	curCancel := m.ipListCurCancel
	m.ipListWorkerStop = nil
	m.ipListWorkerDone = nil
	m.ipListQueued = nil
	m.ipListWorkMu.Unlock()

	if curCancel != nil {
		curCancel()
	}
	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
}

func (m *Manager) ipListWorkerLoop(workerCtx context.Context, wakeCh <-chan struct{}) {
	var retryTimer *time.Timer
	var retryCh <-chan time.Time
	stopRetryTimer := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer = nil
			retryCh = nil
		}
	}
	defer stopRetryTimer()

	for {
		// 1. 优先取队列中最新的待处理清单（latest-wins）
		var job *wire.IPListApply
		m.ipListWorkMu.Lock()
		if m.ipListQueued != nil {
			job = m.ipListQueued
			m.ipListQueued = nil
			m.ipListActiveRev = job.Revision
		}
		m.ipListWorkMu.Unlock()

		// 2. 若队列为空，检查是否到了下载失败的退避重试时间
		if job == nil {
			m.ipListStateMu.Lock()
			if m.ipListPendingApply != nil && !time.Now().Before(m.ipListDLRetryAt) {
				cp := *m.ipListPendingApply
				cp.Lists = append([]wire.IPListSpec(nil), m.ipListPendingApply.Lists...)
				job = &cp
			}
			m.ipListStateMu.Unlock()
			if job != nil {
				m.ipListWorkMu.Lock()
				m.ipListActiveRev = job.Revision
				m.ipListWorkMu.Unlock()
			}
		}

		if job != nil {
			stopRetryTimer()
			jobCtx, jobCancel := context.WithCancel(workerCtx)
			m.ipListWorkMu.Lock()
			// 若在创建 jobCtx 之前又有新清单入队，直接取消本次旧任务并立刻循环取新清单
			if m.ipListQueued != nil {
				m.ipListWorkMu.Unlock()
				jobCancel()
				continue
			}
			m.ipListCurCancel = jobCancel
			m.ipListWorkMu.Unlock()

			m.applyIPListsJob(jobCtx, *job)

			m.ipListWorkMu.Lock()
			m.ipListCurCancel = nil
			m.ipListActiveRev = 0
			m.ipListWorkMu.Unlock()
			jobCancel()
			continue
		}

		// 3. 若有待重试的失败下载，设置下一次退避唤醒定时器
		stopRetryTimer()
		m.ipListStateMu.Lock()
		if m.ipListPendingApply != nil {
			d := time.Until(m.ipListDLRetryAt)
			if d < 10*time.Millisecond {
				d = 10 * time.Millisecond
			}
			retryTimer = time.NewTimer(d)
			retryCh = retryTimer.C
		}
		m.ipListStateMu.Unlock()

		select {
		case <-workerCtx.Done():
			return
		case <-wakeCh:
		case <-retryCh:
		}
	}
}

// ApplyIPLists 非阻塞入队主控下发的 ip_list.apply（latest-wins）：
// 仅保留最新一份待处理清单并立即取消进行中的旧下载，绝不阻塞 policyCh（踢 IP / 访问规则 / IP 屏蔽）。
func (m *Manager) ApplyIPLists(_ context.Context, apply wire.IPListApply) {
	if m.ipBlocker == nil {
		return
	}
	defer m.ensureIPBlockMaintenanceLoop()
	cp := apply
	cp.Lists = append([]wire.IPListSpec(nil), apply.Lists...)

	m.ipListStateMu.Lock()
	appliedRev := m.ipListAppliedRev
	pendingRev := int64(0)
	if m.ipListPendingApply != nil {
		pendingRev = m.ipListPendingApply.Revision
	}
	m.ipListStateMu.Unlock()

	m.ipListWorkMu.Lock()
	maxRev := appliedRev
	if pendingRev > maxRev {
		maxRev = pendingRev
	}
	if m.ipListQueued != nil && m.ipListQueued.Revision > maxRev {
		maxRev = m.ipListQueued.Revision
	}
	if m.ipListActiveRev > maxRev {
		maxRev = m.ipListActiveRev
	}
	if cp.Revision > 0 && cp.Revision < maxRev {
		m.ipListWorkMu.Unlock()
		m.log.Debug("ignoring stale ip_list.apply revision", "revision", cp.Revision, "current", maxRev)
		return
	}
	m.ipListQueued = &cp
	cancelCur := m.ipListCurCancel
	wakeCh := m.ipListWakeCh
	m.ipListWorkMu.Unlock()

	// 新清单到达时立即取消进行中的旧下载，避免旧下载拖延或覆盖新清单
	if cancelCur != nil {
		cancelCur()
	}
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) applyIPListsJob(jobCtx context.Context, apply wire.IPListApply) {
	dir := m.ipListDir()
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			if jobCtx.Err() != nil {
				return
			}
			m.recordIPListDownloadError(apply, fmt.Errorf("mkdir ip-lists: %w", err))
			return
		}
	}

	coreInputs := make([]ipblock.IPListInput, 0, len(apply.Lists))
	nftItems := make([]nft.IPListSyncItem, 0, len(apply.Lists))
	referenced := make(map[string]struct{}, len(apply.Lists))

	for _, spec := range apply.Lists {
		if jobCtx.Err() != nil {
			return
		}
		sha := strings.ToLower(strings.TrimSpace(spec.SHA256))
		if spec.ID <= 0 || !isValidSHA256Hex(sha) {
			m.recordIPListDownloadError(apply, fmt.Errorf("invalid ip list spec id=%d sha256=%q", spec.ID, spec.SHA256))
			return
		}
		referenced[sha] = struct{}{}

		var v4, v6 []netip.Prefix
		var err error
		filePath := ""
		if dir != "" {
			filePath = filepath.Join(dir, sha+".txt")
			v4, v6, err = loadAndVerifyIPListFile(filePath, spec)
		} else {
			err = os.ErrNotExist
		}
		if err != nil {
			// 本地无有效缓存，走 HTTP 下载（受 jobCtx 取消控制）
			var raw []byte
			raw, err = m.downloadIPListBody(jobCtx, sha)
			if err != nil {
				if jobCtx.Err() != nil {
					return
				}
				m.recordIPListDownloadError(apply, err)
				return
			}
			v4, v6, err = verifyAndParseIPList(raw, spec)
			if err != nil {
				if jobCtx.Err() != nil {
					return
				}
				m.recordIPListDownloadError(apply, err)
				return
			}
			if filePath != "" {
				if werr := writeFileAtomic(filePath, raw, 0o600); werr != nil {
					m.log.Warn("persist ip list body failed", "sha256", sha, "err", werr)
				}
			}
		}

		coreInputs = append(coreInputs, ipblock.IPListInput{
			ID:      spec.ID,
			SHA256:  sha,
			Observe: spec.Observe,
			V4:      v4,
			V6:      v6,
		})
		nftItems = append(nftItems, nft.IPListSyncItem{
			ID:      spec.ID,
			SHA256:  sha,
			Observe: spec.Observe,
			V4:      v4,
			V6:      v6,
		})
	}

	// 提交前再次检查是否已被更新的清单取代或已关闭，避免旧清单覆盖新清单
	if jobCtx.Err() != nil {
		return
	}
	m.ipListWorkMu.Lock()
	superseded := m.ipListQueued != nil
	m.ipListWorkMu.Unlock()
	if superseded {
		return
	}

	if dir != "" {
		manifestSaved := false
		if manifestBytes, err := json.MarshalIndent(apply, "", "  "); err == nil {
			if werr := writeFileAtomic(filepath.Join(dir, "manifest.json"), manifestBytes, 0o600); werr != nil {
				m.log.Warn("persist ip list manifest failed", "err", werr)
			} else {
				manifestSaved = true
			}
		}
		if manifestSaved {
			gcIPListFiles(dir, referenced)
		}
	}

	m.ipListStateMu.Lock()
	m.ipListAppliedRev = apply.Revision
	m.ipListItems = nftItems
	m.ipListPendingApply = nil
	m.ipListDLBackoff = 0
	m.ipListDLRetryAt = time.Time{}
	m.ipListStateMu.Unlock()

	// 先切换用户态不可变快照
	m.ipBlocker.SetIPLists(coreInputs)

	// 同步 nftables（独立超时上下文）
	m.SyncIPListNFT(context.Background())

	// 断开命中新拦截名单的已有连接（observe 名单不触发断开）
	m.killBlockedConnections()
}

func (m *Manager) recordIPListDownloadError(apply wire.IPListApply, err error) {
	errMsg := truncateErr(err.Error())
	m.ipListStateMu.Lock()
	cp := apply
	cp.Lists = append([]wire.IPListSpec(nil), apply.Lists...)
	m.ipListPendingApply = &cp
	if m.ipListDLBackoff <= 0 {
		m.ipListDLBackoff = ipListDownloadInitBO
	} else {
		m.ipListDLBackoff = min(m.ipListDLBackoff*2, ipListDownloadMaxBO)
	}
	retryIn := m.ipListDLBackoff
	m.ipListDLRetryAt = time.Now().Add(retryIn)
	prevState, prevRev, prevErr := m.ipListState, m.ipListReportedRev, m.ipListErr
	m.ipListState = "error"
	m.ipListReportedRev = apply.Revision
	m.ipListErr = errMsg
	changed := prevState != m.ipListState || prevRev != m.ipListReportedRev || prevErr != m.ipListErr
	m.ipListStateMu.Unlock()

	m.log.Warn("apply ip lists download/verify failed; keeping previous lists and scheduling retry",
		"revision", apply.Revision, "retry_in", retryIn, "err", err)
	if changed {
		m.notifyIPListStateChange()
	}
}

func (m *Manager) downloadIPListBody(parentCtx context.Context, sha string) ([]byte, error) {
	m.ipListStateMu.Lock()
	cfg := m.ipListDLCfg
	m.ipListStateMu.Unlock()

	if cfg.masterURL == "" {
		return nil, errors.New("iplist: master url not configured")
	}
	dlURL := cfg.masterURL + "/api/agent/ip-lists/" + sha
	ctx, cancel := context.WithTimeout(parentCtx, ipListDownloadTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return nil, fmt.Errorf("iplist: build request: %w", err)
	}
	if cfg.token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.token)
	}
	resp, err := cfg.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("iplist: download %s: %w", sha[:min(8, len(sha))], err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("iplist: download %s: HTTP %d", sha[:min(8, len(sha))], resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ipListMaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("iplist: read body %s: %w", sha[:min(8, len(sha))], err)
	}
	if len(raw) > ipListMaxBodyBytes {
		return nil, fmt.Errorf("iplist: body %s exceeds max size %d", sha[:min(8, len(sha))], ipListMaxBodyBytes)
	}
	return raw, nil
}

// SyncIPListNFT 将当前生效 IP 名单与监听端口/Allow 同步到独立表 inet zproxy_iplist。
func (m *Manager) SyncIPListNFT(_ context.Context) {
	defer m.ensureIPBlockMaintenanceLoop()
	if m.ipBlocker == nil || m.ipListNFT == nil {
		return
	}
	m.ipListSyncMu.Lock()
	defer m.ipListSyncMu.Unlock()

	nftCtx, cancel := context.WithTimeout(context.Background(), ipListNFTSyncTimeout)
	defer cancel()

	m.ipListStateMu.Lock()
	items := append([]nft.IPListSyncItem(nil), m.ipListItems...)
	appliedRev := m.ipListAppliedRev
	m.ipListStateMu.Unlock()

	tcpPorts, udpPorts := m.collectAllListeningPorts()
	allowV4, allowV6 := m.ipBlocker.AllowPrefixesForIPList()
	isEmpty := len(items) == 0 || (len(tcpPorts) == 0 && len(udpPorts) == 0)

	drained, err := m.ipListNFT.Sync(nftCtx, tcpPorts, udpPorts, items, allowV4, allowV6)
	if len(drained) > 0 {
		m.ipBlocker.AddExternalListHits(drained)
	}
	m.ipBlocker.SetIPListNFTActive(m.ipListNFT.Active())

	var newState, newErr string
	if err != nil {
		if errors.Is(err, nft.ErrUnavailable) || errors.Is(err, nft.ErrNoPermission) {
			if isEmpty {
				m.log.Debug("skip nftables iplist cleanup without nft capability", "err", err)
				newState = "ok"
			} else {
				m.log.Warn("nftables unavailable for ip lists; running in userspace_only mode", "err", err)
				newState = "userspace_only"
				newErr = truncateErr(err.Error())
			}
			m.ipListRetryMu.Lock()
			m.ipListNFTNeedRetry = false
			m.ipListNFTBackoff = 0
			m.ipListNFTRetryAt = time.Time{}
			m.ipListRetryMu.Unlock()
		} else {
			newState = "error"
			newErr = truncateErr(err.Error())
			m.scheduleIPListNFTRetryLocked(err)
		}
	} else {
		newState = "ok"
		if isEmpty {
			m.ipListLastLeaseUnix.Store(0)
		} else {
			m.ipListLastLeaseUnix.Store(time.Now().Unix())
		}
		m.ipListRetryMu.Lock()
		m.ipListNFTNeedRetry = false
		m.ipListNFTBackoff = 0
		m.ipListNFTRetryAt = time.Time{}
		m.ipListRetryMu.Unlock()
	}

	m.ipListStateMu.Lock()
	// 写回前再次检查，防止 Sync 耗时期间有新 revision 下载失败或已切换版本被旧结果覆盖
	if m.ipListPendingApply != nil || m.ipListAppliedRev != appliedRev {
		m.ipListStateMu.Unlock()
		return
	}
	prevState, prevRev, prevErr := m.ipListState, m.ipListReportedRev, m.ipListErr
	m.ipListState = newState
	m.ipListReportedRev = appliedRev
	m.ipListErr = newErr
	changed := prevState != m.ipListState || prevRev != m.ipListReportedRev || prevErr != m.ipListErr
	m.ipListStateMu.Unlock()

	if changed {
		m.notifyIPListStateChange()
	}
}

func (m *Manager) scheduleIPListNFTRetryLocked(err error) {
	m.ipListRetryMu.Lock()
	m.ipListNFTNeedRetry = true
	maxBO := ipBlockMaxBackoff
	if m.ipBlockLeaseDur > 0 {
		if capByLease := m.ipBlockLeaseDur / 6; capByLease > 0 && capByLease < maxBO {
			maxBO = capByLease
		}
	}
	if maxBO < time.Second {
		maxBO = time.Second
	}
	if m.ipListNFTBackoff <= 0 {
		base := m.ipBlockTickDur
		if base <= 0 {
			base = ipBlockInitialBackoff
		}
		if base > maxBO {
			base = maxBO
		}
		m.ipListNFTBackoff = base
	} else {
		m.ipListNFTBackoff = min(m.ipListNFTBackoff*2, maxBO)
	}
	retryIn := m.ipListNFTBackoff
	m.ipListNFTRetryAt = time.Now().Add(retryIn)
	m.ipListRetryMu.Unlock()
	m.log.Warn("sync/renew nftables iplist failed; will retry with backoff", "err", err, "retry_in", retryIn)
}

func (m *Manager) ipListNeedsMaintenance() bool {
	m.ipListRetryMu.Lock()
	needRetry := m.ipListNFTNeedRetry
	m.ipListRetryMu.Unlock()
	if needRetry {
		return true
	}
	return m.ipListLastLeaseUnix.Load() > 0 && m.ipListNFT != nil && m.ipListNFT.Active()
}

// maybeRenewIPListLease 由常驻维护循环周期调用（与主控会话和 HTTP 下载无关）：仅处理 nft 同步重试与每 5 分钟 lease 续租。
func (m *Manager) maybeRenewIPListLease() {
	now := time.Now()

	// 1. 检查失败的 nft 同步/续租退避重试
	m.ipListRetryMu.Lock()
	needRetry := m.ipListNFTNeedRetry
	retryReady := needRetry && !now.Before(m.ipListNFTRetryAt)
	m.ipListRetryMu.Unlock()
	if needRetry {
		if retryReady {
			m.SyncIPListNFT(context.Background())
		}
		return
	}

	// 2. 每 5 分钟（或缩短租约的 lease/3）单事务刷新 lease 集合，不触碰名单集合
	if last := m.ipListLastLeaseUnix.Load(); last > 0 && m.ipListNFT != nil && m.ipListNFT.Active() {
		renewDur := m.ipBlockRenewDur
		if renewDur <= 0 {
			renewDur = nft.DefaultIPListLease / 3
		}
		if leaseRenewDue(now, last, renewDur) {
			m.ipListSyncMu.Lock()
			ctx, cancel := context.WithTimeout(context.Background(), ipBlockNFTSyncTimeout)
			err := m.ipListNFT.RenewLease(ctx)
			cancel()
			m.ipListSyncMu.Unlock()
			if err != nil {
				m.scheduleIPListNFTRetryLocked(err)
			} else {
				m.ipListLastLeaseUnix.Store(time.Now().Unix())
			}
		}
	}
}

// CollectIPListReport 采集 IP 名单状态与增量命中；force=true 时（如重连或状态变化）即使无命中也返回。
func (m *Manager) CollectIPListReport(force bool) (wire.IPListReport, bool) {
	if m.ipBlocker == nil {
		return wire.IPListReport{}, false
	}
	if m.ipListNFT != nil && m.ipListNFT.Active() {
		readCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		nftHits := m.ipListNFT.ReadHits(readCtx)
		cancel()
		if len(nftHits) > 0 {
			m.ipBlocker.AddExternalListHits(nftHits)
		}
	}
	hits := m.ipBlocker.DrainListHits()

	m.ipListStateMu.Lock()
	state := m.ipListState
	if state == "" {
		state = "ok"
	}
	rev := m.ipListReportedRev
	if rev == 0 {
		rev = m.ipListAppliedRev
	}
	errStr := m.ipListErr
	changed := state != m.ipListLastSentState || rev != m.ipListLastSentRev || errStr != m.ipListLastSentErr
	if force || changed || len(hits) > 0 {
		m.ipListLastSentState = state
		m.ipListLastSentRev = rev
		m.ipListLastSentErr = errStr
		m.ipListStateMu.Unlock()
		return wire.IPListReport{
			Time:     time.Now().Unix(),
			Revision: rev,
			State:    state,
			Error:    errStr,
			Hits:     hits,
		}, true
	}
	m.ipListStateMu.Unlock()
	return wire.IPListReport{}, false
}

// RequeueIPListReport 在 ip_list.report 发送失败时将已消费的命中增量放回，并重置上次发送状态以便下次补报（X02）。
func (m *Manager) RequeueIPListReport(rep wire.IPListReport) {
	if m.ipBlocker != nil && len(rep.Hits) > 0 {
		m.ipBlocker.AddExternalListHits(rep.Hits)
	}
	m.ipListStateMu.Lock()
	m.ipListLastSentState = ""
	m.ipListStateMu.Unlock()
}

func loadAndVerifyIPListFile(path string, spec wire.IPListSpec) ([]netip.Prefix, []netip.Prefix, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return verifyAndParseIPList(raw, spec)
}

func verifyAndParseIPList(raw []byte, spec wire.IPListSpec) ([]netip.Prefix, []netip.Prefix, error) {
	sum := sha256.Sum256(raw)
	gotSHA := hex.EncodeToString(sum[:])
	wantSHA := strings.ToLower(strings.TrimSpace(spec.SHA256))
	if gotSHA != wantSHA {
		return nil, nil, fmt.Errorf("iplist: sha256 mismatch for list %d: got %s want %s", spec.ID, gotSHA, wantSHA)
	}

	var v4, v6 []netip.Prefix
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return nil, nil, fmt.Errorf("iplist: invalid cidr %q in list %d: %w", line, spec.ID, err)
		}
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("iplist: scan list %d: %w", spec.ID, err)
	}
	if spec.Count >= 0 && len(v4)+len(v6) != spec.Count {
		return nil, nil, fmt.Errorf("iplist: count mismatch for list %d: got %d want %d", spec.ID, len(v4)+len(v6), spec.Count)
	}
	return v4, v6, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sanitizeSHA(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if isValidSHA256Hex(s) {
		return s
	}
	return "invalid"
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".iplist-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func gcIPListFiles(dir string, referenced map[string]struct{}) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".txt") {
			continue
		}
		sha := strings.TrimSuffix(name, ".txt")
		if _, ok := referenced[sha]; !ok {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

func truncateErr(s string) string {
	if len(s) <= ipListMaxErrLen {
		return s
	}
	return s[:ipListMaxErrLen]
}
