package alerts

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strconv"
	"time"

	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

const (
	defaultNodeCheckInterval = 15 * time.Second
	defaultCertCheckInterval = 1 * time.Hour
)

// Start 启动后台监控协程（节点离线/恢复检测、证书即将到期检测、节点月流量额度检测）。
func (s *Service) Start(ctx context.Context) {
	nodeInterval := defaultNodeCheckInterval
	if raw := os.Getenv("ZPROXY_ALERT_CHECK_INTERVAL_SEC"); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			nodeInterval = time.Duration(sec) * time.Second
		}
	}

	s.monWg.Add(2)
	go func() {
		defer s.monWg.Done()
		ticker := time.NewTicker(nodeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.baseCtx.Done():
				return
			case <-ticker.C:
				safego.Run(s.log, "alerts.check_nodes_offline", func() {
					done := watchdog.Begin("alert_check")
					defer done(nil)
					s.CheckNodesOffline(ctx)
				})
			}
		}
	}()

	go func() {
		defer s.monWg.Done()
		// 启动后延迟一小段再巡检证书到期，避免启动瞬间抖动
		if ctx.Err() == nil && s.baseCtx.Err() == nil {
			safego.Run(s.log, "alerts.check_certs_expiring", func() {
				s.CheckCertificatesExpiring(ctx)
			})
		}
		ticker := time.NewTicker(defaultCertCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.baseCtx.Done():
				return
			case <-ticker.C:
				safego.Run(s.log, "alerts.check_certs_expiring", func() {
					s.CheckCertificatesExpiring(ctx)
				})
			}
		}
	}()
}

func (s *Service) nodeOfflineThresholdSec(ctx context.Context) int64 {
	if raw := os.Getenv("ZPROXY_ALERT_NODE_OFFLINE_SEC"); raw != "" {
		if sec, err := strconv.ParseInt(raw, 10, 64); err == nil && sec > 0 {
			return sec
		}
	}
	th := s.RuleThreshold(ctx, EventNodeOffline)
	mins := th.Minutes
	if mins <= 0 {
		mins = 3
	}
	return int64(mins) * 60
}

// CheckNodesOffline 扫描所有已启用节点，判定离线持续时长与恢复状态。
func (s *Service) CheckNodesOffline(ctx context.Context) {
	s.monMu.Lock()
	isOnline := s.isNodeOnline
	s.monMu.Unlock()
	if isOnline == nil {
		return
	}

	nodes, err := s.store.ListNodeOfflineCheckInfo(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("alerts: list nodes for offline check failed", "err", err)
		}
		return
	}
	if len(nodes) == 0 {
		return
	}

	thresholdSec := s.nodeOfflineThresholdSec(ctx)
	nowUnix := s.now().Unix()
	activeIDs := make(map[int64]bool, len(nodes))

	for _, n := range nodes {
		activeIDs[n.ID] = true
		if !n.Enabled {
			s.monMu.Lock()
			delete(s.offlineSince, n.ID)
			delete(s.alertedOffline, n.ID)
			s.monMu.Unlock()
			continue
		}

		online := isOnline(n.ID)
		if online {
			s.monMu.Lock()
			wasAlerted := s.alertedOffline[n.ID]
			offSince := s.offlineSince[n.ID]
			s.seenOnline[n.ID] = true
			delete(s.offlineSince, n.ID)
			delete(s.alertedOffline, n.ID)
			s.monMu.Unlock()

			if wasAlerted {
				durSec := nowUnix - offSince
				if durSec < 0 {
					durSec = 0
				}
				s.Emit(ctx, Event{
					Type:       EventNodeRecovered,
					Severity:   SeverityInfo,
					IsRecovery: true,
					Subject: Subject{
						Kind: "node",
						ID:   strconv.FormatInt(n.ID, 10),
						Name: n.Name,
					},
					Message: fmt.Sprintf("服务器 %s 已恢复在线", n.Name),
					Fields: map[string]string{
						"offline_seconds": strconv.FormatInt(durSec, 10),
					},
				})
			}
			continue
		}

		// 尚未连接过的全新节点不触发离线告警
		s.monMu.Lock()
		hadOnline := s.seenOnline[n.ID] || n.LastSeenAt > 0
		if !hadOnline {
			s.monMu.Unlock()
			continue
		}
		since, ok := s.offlineSince[n.ID]
		if !ok {
			if n.LastSeenAt > 0 && n.LastSeenAt < nowUnix {
				since = n.LastSeenAt
			} else {
				since = nowUnix
			}
			s.offlineSince[n.ID] = since
		}
		alreadyAlerted := s.alertedOffline[n.ID]
		if !alreadyAlerted && nowUnix-since >= thresholdSec {
			s.alertedOffline[n.ID] = true
			s.monMu.Unlock()

			offlineMins := (nowUnix - since) / 60
			s.Emit(ctx, Event{
				Type:     EventNodeOffline,
				Severity: SeverityCritical,
				Subject: Subject{
					Kind: "node",
					ID:   strconv.FormatInt(n.ID, 10),
					Name: n.Name,
				},
				Message: fmt.Sprintf("服务器 %s 已离线超过 %d 秒", n.Name, nowUnix-since),
				Fields: map[string]string{
					"offline_seconds": strconv.FormatInt(nowUnix-since, 10),
					"offline_minutes": strconv.FormatInt(offlineMins, 10),
				},
			})
			continue
		}
		s.monMu.Unlock()
	}

	// 清理已删除节点的内存状态
	s.monMu.Lock()
	for id := range s.offlineSince {
		if !activeIDs[id] {
			delete(s.offlineSince, id)
			delete(s.alertedOffline, id)
		}
	}
	for id := range s.seenOnline {
		if !activeIDs[id] {
			delete(s.seenOnline, id)
			delete(s.alertedOffline, id)
		}
	}
	s.monMu.Unlock()
}

// CheckCertificatesExpiring 扫描所有证书，对距离到期不足阈值的证书发出告警。
func (s *Service) CheckCertificatesExpiring(ctx context.Context) {
	certs, err := s.store.ListCertificates(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("alerts: list certificates failed", "err", err)
		}
		return
	}
	th := s.RuleThreshold(ctx, EventCertExpiring)
	days := th.Days
	if days <= 0 {
		days = 14
	}
	nowUnix := s.now().Unix()
	for _, c := range certs {
		if c.NotAfter <= 0 {
			continue
		}
		remainSec := c.NotAfter - nowUnix
		if remainSec > int64(days)*86400 {
			continue
		}
		remainDays := remainSec / 86400
		tier := certExpiringTier(remainSec, days)
		sev := SeverityWarning
		msg := fmt.Sprintf("证书 %s 将在 %d 天内到期", c.Name, remainDays)
		if remainSec <= 0 {
			sev = SeverityCritical
			msg = fmt.Sprintf("证书 %s 已过期", c.Name)
		}
		s.Emit(ctx, Event{
			Type:     EventCertExpiring,
			Severity: sev,
			Subject: Subject{
				Kind: "cert",
				ID:   strconv.FormatInt(c.ID, 10),
				Name: c.Name,
			},
			Message: msg,
			Fields: map[string]string{
				"not_after":   time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339),
				"remain_days": strconv.FormatInt(remainDays, 10),
				"tier_days":   strconv.Itoa(tier),
			},
			DedupKey: fmt.Sprintf("%s:cert:%d:exp:%d:tier:%d", EventCertExpiring, c.ID, c.NotAfter, tier),
		})
	}
}

// certExpiringTier 计算证书到期告警档位（首档为规则配置天数，标准档位 14/7/3/1/0）。
func certExpiringTier(remainSec int64, firstTierDays int) int {
	if remainSec <= 0 {
		return 0
	}
	tiers := []int{firstTierDays, 14, 7, 3, 1}
	best := firstTierDays
	for _, t := range tiers {
		if t <= 0 || t > firstTierDays {
			continue
		}
		if remainSec <= int64(t)*86400 && t < best {
			best = t
		}
	}
	return best
}

// DefaultService 返回当前注册为默认分发器的 *Service（未注册或非 *Service 时返回 nil）。
func DefaultService() *Service {
	defaultMu.RLock()
	e := defaultEmitter
	defaultMu.RUnlock()
	if svc, ok := e.(*Service); ok {
		return svc
	}
	return nil
}

// CheckNodeQuotaAlerts 检查指定节点的月流量额度是否达到设定百分比阈值。
func (s *Service) CheckNodeQuotaAlerts(ctx context.Context, nodeID int64) {
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("check node quota alerts: get node failed", "node_id", nodeID, "err", err)
		}
		return
	}
	if node.QuotaBytes <= 0 {
		return
	}
	now := s.now()
	loc := s.store.LoadTimezone(ctx)
	st, _, _, err := s.store.BuildNodeQuotaSummary(ctx, node, now, loc)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("check node quota alerts: build summary failed", "node_id", nodeID, "err", err)
		}
		return
	}
	if st.QuotaBytes <= 0 {
		return
	}
	th := s.RuleThreshold(ctx, EventNodeQuota)
	pct := float64(st.UsedBytes) * 100 / float64(st.QuotaBytes)
	// 同次跨过多个阈值只发最高的那个（M4）
	highestPct := 0
	for _, targetPct := range th.Percents {
		if pct >= float64(targetPct) && targetPct > highestPct {
			highestPct = targetPct
		}
	}
	if highestPct > 0 {
		sev := SeverityWarning
		if highestPct >= 100 {
			sev = SeverityCritical
		}
		s.Emit(ctx, Event{
			Type:     EventNodeQuota,
			Severity: sev,
			Subject: Subject{
				Kind: "node",
				ID:   strconv.FormatInt(node.ID, 10),
				Name: node.Name,
			},
			Message: fmt.Sprintf("服务器 %s 本周期流量已达 %.1f%%（阈值 %d%%）", node.Name, pct, highestPct),
			Fields: map[string]string{
				"used_bytes":  strconv.FormatInt(st.UsedBytes, 10),
				"quota_bytes": strconv.FormatInt(st.QuotaBytes, 10),
				"percent":     fmt.Sprintf("%.1f", pct),
				"threshold":   strconv.Itoa(highestPct),
			},
			DedupKey: fmt.Sprintf("%s:node:%d:p:%d:t:%d", EventNodeQuota, node.ID, st.PeriodStart, highestPct),
		})
	}
}

// RecordProbeResults 更新节点到各探测目标的连续失败计数，达到阈值时触发 probe_failed 告警。
func (s *Service) RecordProbeResults(ctx context.Context, nodeID int64, nodeName string, results []wire.ProbeResult) {
	if len(results) == 0 {
		return
	}
	th := s.RuleThreshold(ctx, EventProbeFailed)
	limit := th.Consecutive
	if limit <= 0 {
		limit = 3
	}
	for _, r := range results {
		key := fmt.Sprintf("%d:%d", nodeID, r.TargetID)
		failed := (r.Sent > 0 && r.Lost >= r.Sent) || (r.Sent == 0 && r.Error != "")
		s.monMu.Lock()
		if !failed {
			delete(s.probeFailCounts, key)
			s.monMu.Unlock()
			continue
		}
		if len(s.probeFailCounts) >= maxProbeFailEntries {
			target := maxProbeFailEntries / 2
			for k := range s.probeFailCounts {
				if len(s.probeFailCounts) <= target {
					break
				}
				delete(s.probeFailCounts, k)
			}
		}
		s.probeFailCounts[key]++
		count := s.probeFailCounts[key]
		s.monMu.Unlock()

		if count >= limit {
			targetName := fmt.Sprintf("target#%d", r.TargetID)
			if t, err := s.store.GetProbeTarget(ctx, r.TargetID); err == nil && t.Name != "" {
				targetName = t.Name
			}
			s.Emit(ctx, Event{
				Type:     EventProbeFailed,
				Severity: SeverityWarning,
				Subject: Subject{
					Kind: "probe",
					ID:   key,
					Name: fmt.Sprintf("%s -> %s", nodeName, targetName),
				},
				Message: fmt.Sprintf("服务器 %s 探测目标 %s 连续失败 %d 次", nodeName, targetName, count),
				Fields: map[string]string{
					"node_id":     strconv.FormatInt(nodeID, 10),
					"target_id":   strconv.FormatInt(r.TargetID, 10),
					"consecutive": strconv.Itoa(count),
					"error":       r.Error,
				},
			})
		}
	}
}

// RecordAdminLoginFailure 记录管理员登录失败并在时间窗口内达到次数阈值时告警。
func (s *Service) RecordAdminLoginFailure(ctx context.Context, username, ip, reason string) {
	// 拒绝于限速/锁定阶段的请求没有校验密码，不为其分配或追加计数。
	if reason == "rate_limited" || reason == "account_locked" {
		return
	}
	th := s.RuleThreshold(ctx, EventAdminLoginFailed)
	countLimit := th.Count
	if countLimit <= 0 {
		countLimit = 5
	}
	winMin := th.WindowMinutes
	if winMin <= 0 {
		winMin = 10
	}
	nowUnix := s.now().Unix()
	cutoff := nowUnix - int64(winMin)*60
	key := sha256.Sum256([]byte(username + "|" + ip))

	s.monMu.Lock()
	prev := s.loginFailAttempts[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts >= cutoff {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, nowUnix)
	s.loginFailAttempts[key] = kept
	failCount := len(kept)
	if len(s.loginFailAttempts) > maxLoginFailEntries {
		for k, list := range s.loginFailAttempts {
			if len(list) == 0 || list[len(list)-1] < cutoff {
				delete(s.loginFailAttempts, k)
			}
		}
		if len(s.loginFailAttempts) > maxLoginFailEntries {
			target := maxLoginFailEntries / 2
			for k := range s.loginFailAttempts {
				if len(s.loginFailAttempts) <= target {
					break
				}
				if k != key {
					delete(s.loginFailAttempts, k)
				}
			}
		}
	}
	s.monMu.Unlock()

	if failCount >= countLimit {
		s.Emit(ctx, Event{
			Type:     EventAdminLoginFailed,
			Severity: SeverityWarning,
			Subject: Subject{
				Kind: "admin",
				ID:   username,
				Name: username,
			},
			Message: fmt.Sprintf("管理员 %s 在 %d 分钟内登录失败 %d 次（来源 IP: %s）", username, winMin, failCount, ip),
			Fields: map[string]string{
				"ip":             ip,
				"reason":         reason,
				"fail_count":     strconv.Itoa(failCount),
				"window_minutes": strconv.Itoa(winMin),
			},
			DedupKey: fmt.Sprintf("%s:admin:%s:%s", EventAdminLoginFailed, username, ip),
		})
	}
}

// CheckAndEmitAdminLoginNewIP 在写入本次登录审计日志前检查是否属于新 IP 登录，若是则触发告警。
func (s *Service) CheckAndEmitAdminLoginNewIP(ctx context.Context, username, ip, ua string) {
	if ip == "" || username == "" {
		return
	}
	hasPrior, seenIP, err := s.store.CheckAdminLoginIPHistory(ctx, username, ip)
	if err != nil {
		s.log.Warn("alerts: check admin login ip history failed", "username", username, "err", err)
		return
	}
	if hasPrior && !seenIP {
		s.Emit(ctx, Event{
			Type:     EventAdminLoginNewIP,
			Severity: SeverityWarning,
			Subject: Subject{
				Kind: "admin",
				ID:   username,
				Name: username,
			},
			Message: fmt.Sprintf("管理员 %s 从新 IP %s 登录", username, ip),
			Fields: map[string]string{
				"ip":         ip,
				"user_agent": ua,
			},
			DedupKey: fmt.Sprintf("%s:admin:%s:%s", EventAdminLoginNewIP, username, ip),
		})
	}
}
