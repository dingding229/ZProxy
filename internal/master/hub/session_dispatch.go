package hub

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"zproxy/internal/logx"
	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func (s *session) handleMessage(env wire.Envelope) {
	switch env.Type {
	case wire.TypeOnlineIPReport:
		rep, err := wire.DecodeData[wire.OnlineIPReport](env)
		if err != nil {
			s.hub.log.Warn("decode online_ip.report failed", "node_id", s.nodeID, "err", err)
			return
		}
		sctx, nid := s.ctx, s.nodeID
		s.hub.spawnAsync("online_ip.report", func() {
			s.hub.RecordOnlineIPReport(sctx, nid, rep)
		})

	case wire.TypeAccessRuleHits:
		hits, err := wire.DecodeData[wire.AccessRuleHits](env)
		if err != nil {
			s.hub.log.Warn("decode access_rule.hits failed", "node_id", s.nodeID, "err", err)
			return
		}
		if len(hits.Hits) > MaxAccessRuleHits {
			s.hub.log.Warn("access_rule.hits truncated", "node_id", s.nodeID, "orig", len(hits.Hits), "limit", MaxAccessRuleHits)
			hits.Hits = hits.Hits[:MaxAccessRuleHits]
		}
		sctx, nid, nname := s.ctx, s.nodeID, s.nodeName
		s.hub.spawnAsync("access_rule.hits", func() {
			s.hub.HandleAccessRuleHits(sctx, nid, nname, hits)
		})

	case wire.TypeIPBlockReport:
		rep, err := wire.DecodeData[wire.IPBlockReport](env)
		if err != nil {
			s.hub.log.Warn("decode ip_block.report failed", "node_id", s.nodeID, "err", err)
			return
		}
		if len(rep.Failures) > 500 {
			rep.Failures = rep.Failures[:500]
		}
		if len(rep.Hits) > 5000 {
			rep.Hits = rep.Hits[:5000]
		}
		s.hub.mu.RLock()
		cb := s.hub.onIPBlockReport
		s.hub.mu.RUnlock()
		if cb != nil {
			sctx, nid, nname := s.ctx, s.nodeID, s.nodeName
			s.hub.spawnAsync("ip_block.report", func() {
				cb(sctx, nid, nname, rep)
			})
		}

	case wire.TypeIPListReport:
		rep, err := wire.DecodeData[wire.IPListReport](env)
		if err != nil {
			s.hub.log.Warn("decode ip_list.report failed", "node_id", s.nodeID, "err", err)
			return
		}
		if len(rep.Hits) > 5000 {
			rep.Hits = rep.Hits[:5000]
		}
		if len(rep.Error) > 300 {
			rep.Error = rep.Error[:300]
		}
		s.hub.mu.RLock()
		cb := s.hub.onIPListReport
		s.hub.mu.RUnlock()
		if cb != nil {
			sctx, nid, nname := s.ctx, s.nodeID, s.nodeName
			s.hub.spawnAsync("ip_list.report", func() {
				cb(sctx, nid, nname, rep)
			})
		}

	case wire.TypePortGuardReport:
		rep, err := wire.DecodeData[wire.PortGuardReport](env)
		if err != nil {
			s.hub.log.Warn("decode port_guard.report failed", "node_id", s.nodeID, "err", err)
			return
		}
		if len(rep.Drops) > 100 {
			rep.Drops = rep.Drops[:100]
		}
		if len(rep.Reason) > 300 {
			rep.Reason = rep.Reason[:300]
		}
		s.hub.mu.RLock()
		cb := s.hub.onPortGuardReport
		s.hub.mu.RUnlock()
		if cb != nil {
			// 在会话读循环内同步按序处理，保证同一节点的状态上报严格有序且不因异步池满丢失。
			cb(s.ctx, s.nodeID, s.nodeName, rep)
		}

	case wire.TypeLogReport:
		s.handleLogReport(env)

	case wire.TypeHeartbeat:
		s.handleHeartbeat(env)

	case wire.TypeConfigResult:
		s.handleConfigResult(env)

	case wire.TypeTrafficReport:
		s.handleTrafficReport(env)

	case wire.TypeProbeReport:
		s.handleProbeReport(env)

	case wire.TypeUpgradeResult:
		s.handleUpgradeResult(env)

	case wire.TypeLogsChunk:
		chunk, err := wire.DecodeData[wire.LogsChunk](env)
		if err != nil {
			s.hub.log.Warn("decode logs.chunk failed", "node_id", s.nodeID, "err", err)
			return
		}
		if s.hub.logBroker != nil {
			s.hub.logBroker.Publish(s.nodeID, chunk)
		}

	case wire.TypeError:
		e, err := wire.DecodeData[wire.Error](env)
		if err != nil {
			s.hub.log.Warn("decode agent error failed", "node_id", s.nodeID, "err", err)
			return
		}
		s.hub.log.Warn("agent reported error", "node_id", s.nodeID, "code", e.Code, "message", e.Message)

	default:
		s.hub.log.Warn("ignoring unknown agent message type", "node_id", s.nodeID, "type", env.Type)
	}
}

func (s *session) handleHeartbeat(env wire.Envelope) {
	hb, err := wire.DecodeData[wire.Heartbeat](env)
	if err != nil {
		s.hub.log.Warn("decode heartbeat failed", "node_id", s.nodeID, "err", err)
		return
	}
	now := s.hub.now()
	recordPeak, peakHour := s.hub.setHeartbeat(s.nodeID, hb)

	var shouldPersist bool
	s.mu.Lock()
	s.lastHeartbeatAt = now
	if now.Sub(s.lastDBSeenAt) >= defaultDBLastSeenMinStep {
		s.lastDBSeenAt = now
		shouldPersist = true
	}
	s.mu.Unlock()

	if shouldPersist {
		if err := s.hub.store.UpdateNodeLastSeen(s.ctx, s.nodeID, now.Unix()); err != nil && s.ctx.Err() == nil {
			s.hub.log.Warn("update node last_seen failed", "node_id", s.nodeID, "err", err)
		}
	}
	if recordPeak {
		if err := s.hub.store.RecordNodePeakHourly(s.ctx, s.nodeID, peakHour, hb.NetRxBps, hb.NetTxBps); err != nil && s.ctx.Err() == nil {
			s.hub.log.Warn("record node peak hourly failed", "node_id", s.nodeID, "err", err)
		}
	}

	// 处理 Agent 上报的公网 IPv4 / IPv6（仅当值变化时写库；地址为空或非法时自动填入）。
	s.handleReportedPublicIPs(hb.PublicIPv4, hb.PublicIPv6, now.Unix())

	// 网卡累计差值入库与服务器额度实时评估：
	// 在线状态已由内存 session 与 setHeartbeat 实时维护；空载/极小控制面流量按 60s 或 >=64KiB 合并落库，
	// 计数器完全未变化时跳过 SQL 写入，避免每 15s 心跳空转写 WAL。
	if hb.NetRxTotal > 0 || hb.NetTxTotal > 0 {
		const netFlushMinInterval = 60 * time.Second
		const netFlushMinBytes uint64 = 64 * 1024

		s.mu.Lock()
		shouldFlushNet := false
		if !s.hasFlushedNet {
			shouldFlushNet = true
		} else if hb.NetRxTotal < s.lastFlushedRx || hb.NetTxTotal < s.lastFlushedTx {
			// 网卡计数器回绕/重启，立即落库
			shouldFlushNet = true
		} else if hb.NetRxTotal != s.lastFlushedRx || hb.NetTxTotal != s.lastFlushedTx {
			delta := (hb.NetRxTotal - s.lastFlushedRx) + (hb.NetTxTotal - s.lastFlushedTx)
			if delta >= netFlushMinBytes || now.Sub(s.lastNetFlushAt) >= netFlushMinInterval {
				shouldFlushNet = true
			}
		}
		s.mu.Unlock()

		if shouldFlushNet {
			loc := s.hub.store.LoadTimezone(s.ctx)
			drx, dtx, err := s.hub.store.RecordNodeNetCounters(s.ctx, s.nodeID, hb.NetRxTotal, hb.NetTxTotal, now.Unix(), loc)
			if err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("record node net counters failed", "node_id", s.nodeID, "err", err)
			} else if err == nil {
				s.mu.Lock()
				s.hasFlushedNet = true
				s.lastFlushedRx = hb.NetRxTotal
				s.lastFlushedTx = hb.NetTxTotal
				s.lastNetFlushAt = now
				s.mu.Unlock()
				if drx > 0 || dtx > 0 {
					s.evaluateNodeQuotaAfterNet(now, loc)
				}
			}
		}
	}
}

func (s *session) evaluateNodeQuotaAfterNet(now time.Time, loc *time.Location) {
	if res, qerr := s.hub.store.EvaluateNodeQuota(s.ctx, s.nodeID, now, loc); qerr != nil && s.ctx.Err() == nil {
		s.hub.log.Warn("evaluate node quota failed", "node_id", s.nodeID, "err", qerr)
	} else if qerr == nil {
		if res.ConfigChanged {
			s.hub.NotifyConfigChanged(s.nodeID)
			if relayNodes, rerr := s.hub.store.ListRangeRelayNodeIDsForLandingNodes(s.ctx, []int64{s.nodeID}); rerr != nil {
				if s.ctx.Err() == nil {
					s.hub.log.Warn("list range relay nodes after quota change failed", "node_id", s.nodeID, "err", rerr)
				}
			} else {
				for _, rnid := range relayNodes {
					if _, berr := s.hub.store.BumpNodeRevision(s.ctx, rnid); berr != nil && s.ctx.Err() == nil {
						s.hub.log.Warn("bump relay node revision after quota change failed", "node_id", s.nodeID, "relay_node_id", rnid, "err", berr)
					}
					s.hub.NotifyConfigChanged(rnid)
				}
			}
		}
		if svc := alerts.DefaultService(); svc != nil {
			svc.CheckNodeQuotaAlerts(s.ctx, s.nodeID)
		}
	}
}

func (s *session) handleConfigResult(env wire.Envelope) {
	cr, err := wire.DecodeData[wire.ConfigResult](env)
	if err != nil {
		s.hub.log.Warn("decode config.result failed", "node_id", s.nodeID, "err", err)
		return
	}
	s.hub.setConfigResult(s.nodeID, cr)
	ns := s.hub.getNodeConfigSync(s.nodeID)
	if cr.OK {
		ns.recordApplyOK()
		s.hub.confirmNodeAppliedScope(s.ctx, s.nodeID, cr.Revision)
		if err := s.hub.store.UpdateNodeAppliedRev(s.ctx, s.nodeID, cr.Revision); err != nil && s.ctx.Err() == nil {
			s.hub.log.Warn("update node applied_rev failed", "node_id", s.nodeID, "err", err)
		}
	} else {
		ns.recordApplyFailure(s.hub.now(), cr.Revision, isPermanentConfigErrors(cr.Errors))
		errParts := make([]string, 0, len(cr.Errors))
		hasCrash := false
		for _, ie := range cr.Errors {
			errParts = append(errParts, ie.Tag+": "+ie.Error)
			low := strings.ToLower(ie.Error)
			if strings.Contains(low, "crash") || strings.Contains(low, "panic") || strings.Contains(low, "exited") || strings.Contains(low, "killed") || strings.Contains(low, "signal") {
				hasCrash = true
			}
		}
		summary := strings.Join(errParts, "; ")
		if summary == "" {
			summary = "unknown error"
		}
		s.hub.log.Warn("agent config apply reported errors", "node_id", s.nodeID, "revision", cr.Revision, "errors", len(cr.Errors), "detail", summary)
		alerts.Emit(s.ctx, alerts.Event{
			Type:     alerts.EventConfigApplyFailed,
			Severity: alerts.SeverityCritical,
			Subject: alerts.Subject{
				Kind: "node",
				ID:   strconv.FormatInt(s.nodeID, 10),
				Name: s.nodeName,
			},
			Message: fmt.Sprintf("节点 %s 配置下发失败（rev=%d）: %s", s.nodeName, cr.Revision, summary),
			Fields: map[string]string{
				"revision": strconv.FormatInt(cr.Revision, 10),
				"errors":   strconv.Itoa(len(cr.Errors)),
			},
		})
		if hasCrash {
			alerts.Emit(s.ctx, alerts.Event{
				Type:     alerts.EventKernelCrash,
				Severity: alerts.SeverityCritical,
				Subject: alerts.Subject{
					Kind: "node",
					ID:   strconv.FormatInt(s.nodeID, 10),
					Name: s.nodeName,
				},
				Message: fmt.Sprintf("节点 %s 内核或子进程异常退出: %s", s.nodeName, summary),
				Fields: map[string]string{
					"revision": strconv.FormatInt(cr.Revision, 10),
				},
			})
		}
	}
}

func (s *session) handleTrafficReport(env wire.Envelope) {
	rep, err := wire.DecodeData[wire.TrafficReport](env)
	if err != nil {
		s.hub.log.Warn("decode traffic.report failed", "node_id", s.nodeID, "err", err)
		return
	}
	// H05：严禁截断计费数组前缀后仍返回全量 ACK；超限批次拒收并通知 Agent 按上限拆分重发。
	if isOversizedTrafficReport(rep) {
		s.hub.log.Warn("traffic report exceeds batch limits, rejecting without ack",
			"node_id", s.nodeID, "seq", rep.Seq,
			"items", len(rep.Items), "forwards", len(rep.Forwards),
			"outbounds", len(rep.Outbounds), "rule_hits", len(rep.RuleHits),
			"limit", MaxTrafficItems)
		if rep.Seq > 0 {
			if s.hasTrafficV2 {
				_ = s.sendMessage(wire.TypeTrafficNack, env.ID, wire.TrafficNack{
					Seq:          rep.Seq,
					Reason:       "batch_too_large",
					MaxItems:     MaxTrafficItems,
					MaxForwards:  MaxTrafficForwards,
					MaxOutbounds: MaxTrafficOutbounds,
					MaxRuleHits:  MaxTrafficRuleHits,
					MaxBytes:     maxMessageSize,
				})
			} else {
				_ = s.sendMessage(wire.TypeError, env.ID, wire.Error{
					Code:    "traffic_batch_too_large",
					Message: fmt.Sprintf("traffic report seq=%d exceeds max batch limit (%d)", rep.Seq, MaxTrafficItems),
				})
			}
		}
		return
	}
	if len(rep.ConnEvents) > MaxConnEvents {
		s.hub.log.Warn("traffic report conn_events truncated", "node_id", s.nodeID, "seq", rep.Seq, "orig", len(rep.ConnEvents), "limit", MaxConnEvents)
		rep.ConnEvents = rep.ConnEvents[:MaxConnEvents]
	}

	now := s.hub.now()
	masterNow := now.Unix()
	repTime, tClass := classifyReportTime(rep.Time, masterNow)
	skipPlanCharge := tClass == reportTimeTooOld

	// H13 + R2-04 + R5-04 + R5-18：在入账与 ACK 之前按节点已下发配置（含 8 天持久化授权历史）过滤越权条目；
	// 瞬时不可判定（数据库读失败/构建失败/退避）时不得入账也不得发 ACK，按 (node_id, reason_code) 限频记录结构化原因；
	// 永久缺历史授权证据（history_unknown）的条目拆出到 reconciliations 随本批同一事务落盘待对账后放行推进。
	reconciliations, scopeOK, reasonCode, detailErr := s.hub.filterTrafficReportForNodeWithReconciliationsDetailed(s.ctx, s.nodeID, &rep, skipPlanCharge)
	if !scopeOK {
		if s.ctx.Err() == nil {
			allowLog := true
			var sup int64
			if s.hub.reportScopes != nil && s.hub.reportScopes.indeterminateRL != nil {
				allowLog, sup = s.hub.reportScopes.indeterminateRL.Allow(fmt.Sprintf("%d:%s", s.nodeID, reasonCode))
			}
			if allowLog {
				args := []any{"node_id", s.nodeID, "seq", rep.Seq, "reason_code", reasonCode}
				if detailErr != "" {
					args = append(args, "err", detailErr)
				}
				if sup > 0 {
					args = append(args, "suppressed", sup)
				}
				s.hub.log.Warn("traffic report scope indeterminate; skipping ingest and ack for retry", args...)
			}
		}
		return
	}
	if len(reconciliations) > 0 && s.ctx.Err() == nil {
		allowLog := true
		var sup int64
		if s.hub.reportScopes != nil && s.hub.reportScopes.indeterminateRL != nil {
			allowLog, sup = s.hub.reportScopes.indeterminateRL.Allow(fmt.Sprintf("%d:%s", s.nodeID, reasonCode))
		}
		if allowLog {
			args := []any{
				"node_id", s.nodeID,
				"seq", rep.Seq,
				"reason_code", reasonCode,
				"reconciliation_count", len(reconciliations),
			}
			if sup > 0 {
				args = append(args, "suppressed", sup)
			}
			s.hub.log.Warn("traffic report contains legacy unknown-start scope items; persisted for manual reconciliation", args...)
		}
	}

	switch tClass {
	case reportTimeMissing:
		s.hub.log.Warn("traffic report missing time, using master now",
			"node_id", s.nodeID, "seq", rep.Seq, "reported", rep.Time, "master_now", masterNow)
	case reportTimeFuture:
		s.hub.log.Warn("traffic report time in future, clamping to master now",
			"node_id", s.nodeID, "seq", rep.Seq, "reported", rep.Time, "master_now", masterNow)
	case reportTimeTooOld:
		s.hub.log.Warn("traffic report older than 7d backfill window; preserving detail bucket without charging active plan",
			"node_id", s.nodeID, "seq", rep.Seq, "reported", rep.Time, "master_now", masterNow)
	}
	for i := range rep.ConnEvents {
		if evTime, evClass := classifyReportTime(rep.ConnEvents[i].Time, masterNow); evClass == reportTimeMissing || evClass == reportTimeFuture {
			rep.ConnEvents[i].Time = evTime
		}
	}

	// N13 + R4-M05：
	// - 显式 online_snapshot=true 始终更新在线态；
	// - 未声明 CapTrafficV2 的旧 Agent 维持旧行为（每帧更新）；
	// - 已声明 CapTrafficV2 但尚未携带 online_snapshot 的过渡版 Agent：
	//   仅 Seq==0 且无计费载荷的独立快照帧更新在线态，可靠计费帧（Seq>0）绝不覆盖在线态。
	isTransitionalV2OnlineFrame := s.hasTrafficV2 && rep.Seq == 0 &&
		len(rep.Items) == 0 && len(rep.Forwards) == 0 && len(rep.Outbounds) == 0 &&
		len(rep.RuleHits) == 0 && len(rep.NetSnapshots) == 0
	isOnlineSnapshot := rep.OnlineSnapshot || !s.hasTrafficV2 || isTransitionalV2OnlineFrame
	if isOnlineSnapshot {
		if len(rep.Online) > MaxOnlineUsers {
			s.hub.log.Warn("traffic report online users truncated", "node_id", s.nodeID, "seq", rep.Seq, "orig", len(rep.Online), "limit", MaxOnlineUsers)
			rep.Online = rep.Online[:MaxOnlineUsers]
		}
		for i := range rep.Online {
			if len(rep.Online[i].IPs) > MaxIPsPerOnlineUser {
				rep.Online[i].IPs = rep.Online[i].IPs[:MaxIPsPerOnlineUser]
			}
		}

		s.hub.setOnlineUsers(s.nodeID, rep.Online)
		if len(rep.Online) > 0 {
			loc := s.hub.store.LoadTimezone(s.ctx)
			if err := s.hub.store.UpsertUserIPDaily(s.ctx, masterNow, rep.Online, loc); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("upsert user_ip_daily failed",
					"node_id", s.nodeID, "seq", rep.Seq, "online_count", len(rep.Online), "err", err)
			}
		}
	}

	// 批量更新有流量或在线用户的 last_active_at
	activeIDs := make([]int64, 0, len(rep.Items)+len(rep.Online))
	for _, it := range rep.Items {
		if it.Up > 0 || it.Down > 0 {
			activeIDs = append(activeIDs, it.UserID)
		}
	}
	if isOnlineSnapshot {
		for _, u := range rep.Online {
			if u.Conns > 0 {
				activeIDs = append(activeIDs, u.UserID)
			}
		}
	}
	if len(activeIDs) > 0 {
		activeAt := repTime
		if activeAt > masterNow {
			activeAt = masterNow
		}
		if dueIDs := s.hub.filterUsersForLastActiveTouch(activeIDs, activeAt); len(dueIDs) > 0 {
			if err := s.hub.store.TouchUsersLastActive(s.ctx, dueIDs, activeAt); err != nil && s.ctx.Err() == nil {
				s.hub.log.Warn("touch users last_active_at failed",
					"node_id", s.nodeID, "seq", rep.Seq, "user_count", len(dueIDs), "err", err)
			}
		}
	}

	if rep.ConnEventsDropped > 0 {
		s.hub.log.Warn("agent dropped forward conn events", "node_id", s.nodeID, "seq", rep.Seq, "dropped", rep.ConnEventsDropped)
	}

	if rep.Seq > 0 {
		loc := s.hub.store.LoadTimezone(s.ctx)
		// M14 + R-08 + R5-04：代理流量、套餐扣费、转发、连接日志、出站流量、规则命中、网卡分时快照、待对账记录与 last_traffic_seq 在同一事务原子提交；
		// 任意维度失败则回滚且不发 ACK。
		applied, drx, dtx, lastRx, lastTx, err := s.hub.store.IngestTrafficReportFullWithNetAndReconciliations(
			s.ctx, s.nodeID, rep.Seq, repTime,
			rep.Items, rep.Forwards, rep.ConnEvents,
			rep.Outbounds, rep.RuleHits,
			rep.NetSnapshots, reconciliations, masterNow,
			skipPlanCharge, loc,
			func(tag string) {
				s.hub.log.Warn("traffic report references unknown inbound tag", "node_id", s.nodeID, "seq", rep.Seq, "tag", tag)
			},
		)
		if err != nil {
			if s.ctx.Err() == nil {
				s.hub.log.Error("ingest traffic failed", "node_id", s.nodeID, "seq", rep.Seq, "err", err)
			}
			return
		}
		if applied && len(rep.NetSnapshots) > 0 {
			s.mu.Lock()
			s.hasFlushedNet = true
			s.lastFlushedRx = lastRx
			s.lastFlushedTx = lastTx
			s.lastNetFlushAt = now
			s.mu.Unlock()
			if drx > 0 || dtx > 0 {
				s.evaluateNodeQuotaAfterNet(now, loc)
			}
		}
		if applied && len(rep.Items) > 0 && s.hub.onTrafficApplied != nil {
			itemsCopy := append([]wire.TrafficItem(nil), rep.Items...)
			sctx, nid := s.ctx, s.nodeID
			cb := s.hub.onTrafficApplied
			s.hub.spawnAsync("traffic.applied", func() {
				cb(sctx, nid, itemsCopy)
			})
		}
		if err := s.sendMessage(wire.TypeTrafficAck, env.ID, wire.TrafficAck{Seq: rep.Seq}); err != nil && s.ctx.Err() == nil {
			s.hub.log.Warn("send traffic.ack failed", "node_id", s.nodeID, "seq", rep.Seq, "err", err)
		}
	} else if len(reconciliations) > 0 {
		if err := s.hub.store.InsertTrafficScopeReconciliations(s.ctx, reconciliations); err != nil && s.ctx.Err() == nil {
			s.hub.log.Error("insert legacy seq=0 traffic reconciliations failed", "node_id", s.nodeID, "err", err)
		}
	}
}

func (s *session) handleProbeReport(env wire.Envelope) {
	rep, err := wire.DecodeData[wire.ProbeReport](env)
	if err != nil {
		s.hub.log.Warn("decode probe.report failed", "node_id", s.nodeID, "err", err)
		return
	}
	if len(rep.Results) == 0 {
		return
	}
	if len(rep.Results) > MaxProbeResults {
		s.hub.log.Warn("probe report results truncated", "node_id", s.nodeID, "orig", len(rep.Results), "limit", MaxProbeResults)
		rep.Results = rep.Results[:MaxProbeResults]
	}
	ts, clamped := clampReportTime(rep.Time, s.hub.now().Unix())
	if clamped {
		s.hub.log.Warn("probe report time out of window, using master now", "node_id", s.nodeID, "reported", rep.Time, "master_now", ts)
	}
	if err := s.hub.store.InsertProbeResults(s.ctx, s.nodeID, ts, rep.Results); err != nil && s.ctx.Err() == nil {
		s.hub.log.Warn("insert probe results failed", "node_id", s.nodeID, "err", err)
	}
	if svc := alerts.DefaultService(); svc != nil {
		svc.RecordProbeResults(s.ctx, s.nodeID, s.nodeName, rep.Results)
	}
}

func normalizeUpgradeVersion(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}

func (s *session) handleUpgradeResult(env wire.Envelope) {
	res, err := wire.DecodeData[wire.UpgradeResult](env)
	if err != nil {
		s.hub.log.Warn("decode upgrade.result failed", "node_id", s.nodeID, "err", err)
		return
	}

	var (
		state    string
		msg      string
		finished bool
	)
	if !res.OK {
		msg = res.Error
		switch res.Phase {
		case wire.UpgradePhaseRolledBack:
			state = store.UpgradeStateRolledBack
		case wire.UpgradePhaseFailed:
			state = store.UpgradeStateFailed
		case "":
			// N09：仅未声明 upgrade.v2 能力的旧 Agent 允许走空 phase 旧协议兼容；新 Agent 一律拒绝空 phase。
			if s.hasUpgradeV2 {
				s.hub.log.Warn("ignoring upgrade.result with empty failure phase from upgrade.v2 agent",
					"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "version", res.Version)
				return
			}
			if strings.Contains(strings.ToLower(res.Error), "rollback") ||
				strings.Contains(strings.ToLower(res.Error), "rolled_back") {
				state = store.UpgradeStateRolledBack
			} else {
				state = store.UpgradeStateFailed
			}
		default:
			// R2-08：拒绝未知非空 phase
			s.hub.log.Warn("ignoring upgrade.result with unknown failure phase",
				"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "phase", res.Phase, "version", res.Version)
			return
		}
		finished = true
	} else {
		switch res.Phase {
		case wire.UpgradePhaseConnected:
			state = store.UpgradeStateConnected
			msg = "agent connected with target version"
		case wire.UpgradePhaseReady:
			state = store.UpgradeStateReady
			msg = "new agent ready"
		case wire.UpgradePhaseInstalled:
			state = store.UpgradeStateInstalled
			msg = "installed on disk, awaiting confirmation"
		case wire.UpgradePhaseConfirmed:
			state = store.UpgradeStateSucceeded
			msg = "upgrade confirmed stable"
			finished = true
		case "":
			// N09：仅未声明 upgrade.v2 能力的旧 Agent 允许空 phase 走旧版成功兼容；新 Agent 空 phase 一律拒绝。
			if s.hasUpgradeV2 {
				s.hub.log.Warn("ignoring upgrade.result with empty phase from upgrade.v2 agent",
					"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "version", res.Version)
				return
			}
			state = store.UpgradeStateSucceeded
			msg = "upgrade completed"
			finished = true
		default:
			// R2-08：未知非空 phase 拒绝，绝不当成成功
			s.hub.log.Warn("ignoring upgrade.result with unknown phase",
				"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "phase", res.Phase, "version", res.Version)
			return
		}
	}

	ackTerminal := func() {
		if !finished {
			return
		}
		if s.sendCh != nil {
			_ = s.sendMessage(wire.TypeUpgradeResultAck, "", wire.UpgradeResultAck{
				UpgradeID:    res.UpgradeID,
				TaskUID:      res.TaskUID,
				DBInstanceID: res.DBInstanceID,
				Phase:        res.Phase,
				Generation:   res.Generation,
			})
		}
	}

	cleanErrLog := logx.SanitizeError("", res.Error, 512)
	curDBInst := s.hub.store.CurrentDBInstanceID()
	tr, err := s.hub.store.TransitionAgentUpgradeStateTx(s.ctx, store.UpgradeTransitionInput{
		UpgradeID:       res.UpgradeID,
		TaskUID:         res.TaskUID,
		DBInstanceID:    res.DBInstanceID,
		NodeID:          s.nodeID,
		Version:         res.Version,
		Phase:           res.Phase,
		TargetState:     state,
		Message:         msg,
		Finished:        finished,
		BinarySHA256:    res.BinarySHA256,
		Generation:      res.Generation,
		AllowLegacyNoID: !s.hasUpgradeV2,
		CurrentDBInstID: curDBInst,
	})
	if err != nil {
		s.hub.log.Warn("transition agent upgrade state failed; withholding ack",
			"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "task_uid", res.TaskUID, "state", state, "err", err)
		return
	}

	switch tr.Status {
	case store.UpgradeTransitionApplied:
		ackTerminal()
		s.hub.log.Info("agent reported upgrade result",
			"node_id", s.nodeID, "upgrade_id", tr.Record.ID, "task_uid", tr.Record.TaskUID,
			"ok", res.OK, "version", res.Version, "phase", res.Phase, "state", state, "error", cleanErrLog)
	case store.UpgradeTransitionIdempotentSameTerminal:
		s.hub.log.Debug("ignoring duplicate terminal upgrade.result; sending idempotent ack",
			"node_id", s.nodeID, "upgrade_id", tr.Record.ID, "task_uid", tr.Record.TaskUID, "state", tr.Record.State)
		ackTerminal()
	case store.UpgradeTransitionConflict:
		if tr.ConflictAllowAck {
			// R6-03：管理员手动「标记失败并释放」后迟到的合法终态结果，已在 conflict_note 留痕，
			// 回复 ACK 以停止 Agent 无限重发。
			s.hub.log.Warn("late terminal upgrade.result arrived after manual cancel; recorded conflict_note and sending ack",
				"node_id", s.nodeID, "upgrade_id", tr.Record.ID, "task_uid", tr.Record.TaskUID,
				"db_state", tr.Record.State, "reported_state", state, "phase", res.Phase, "conflict_note", tr.Record.ConflictNote)
			ackTerminal()
			return
		}
		// H11 / R5-07：非手动取消的冲突终态绝不回复 ACK，并已在数据库 conflict_note 留痕供人工/对账排查。
		s.hub.log.Warn("conflicting terminal upgrade.result; withholding ack for reconciliation",
			"node_id", s.nodeID, "upgrade_id", tr.Record.ID, "task_uid", tr.Record.TaskUID,
			"db_state", tr.Record.State, "reported_state", state, "phase", res.Phase, "conflict_note", tr.Record.ConflictNote, "reason", tr.RejectReason)
	case store.UpgradeTransitionZeroRows:
		// H11：条件 UPDATE 命中 0 行，绝不回复 ACK。
		s.hub.log.Warn("upgrade conditional update affected 0 rows; withholding ack",
			"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "task_uid", res.TaskUID, "state", state)
	case store.UpgradeTransitionNotFound:
		// R5-07（已知限制：无墓碑表）：缺任务记录时输出 ERROR 级定位日志；
		// 跨实例绝不 ACK；同实例因历史清理缺失记录时按 FA-J-04 对终态幂等回复 ACK 解除无限重发并保留 ERROR 日志供排查。
		if res.DBInstanceID != "" && curDBInst != "" && res.DBInstanceID != curDBInst {
			s.hub.log.Error("upgrade.result references missing task from different db_instance_id; withholding ack",
				"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "task_uid", res.TaskUID,
				"reported_db_instance_id", res.DBInstanceID, "master_db_instance_id", curDBInst,
				"phase", res.Phase, "version", res.Version, "reason", tr.RejectReason)
			return
		}
		s.hub.log.Error("upgrade.result references missing upgrade_id (pruned or unknown); sending idempotent ack for terminal state",
			"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "task_uid", res.TaskUID,
			"reported_db_instance_id", res.DBInstanceID, "master_db_instance_id", curDBInst,
			"phase", res.Phase, "version", res.Version, "finished", finished, "reason", tr.RejectReason)
		ackTerminal()
	case store.UpgradeTransitionRejected:
		s.hub.log.Warn("rejected upgrade.result due to task binding mismatch; withholding ack",
			"node_id", s.nodeID, "upgrade_id", res.UpgradeID, "task_uid", res.TaskUID,
			"phase", res.Phase, "version", res.Version, "reason", tr.RejectReason)
	case store.UpgradeTransitionNonAdvancing:
		s.hub.log.Debug("ignoring non-advancing upgrade.result",
			"node_id", s.nodeID, "upgrade_id", tr.Record.ID, "cur_state", tr.Record.State, "got_state", state)
	}
}
