package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"zproxy/internal/agent/diag"
	"zproxy/internal/agent/logtail"
	"zproxy/internal/agent/probe"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/logx"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

func (c *Client) handleMessage(
	runCtx context.Context,
	sessCtx context.Context,
	wg *sync.WaitGroup,
	env wire.Envelope,
	writeMsg writeMsgFunc,
	tailer *logtail.Tailer,
	policyQ *policyQueue,
	enqueueConfigApply func(wire.Envelope),
) {
	defer safego.Recover(c.log, "agent.handleMessage", "type", env.Type)
	switch env.Type {
	case wire.TypeConfigApply:
		if enqueueConfigApply != nil {
			enqueueConfigApply(env)
		} else {
			c.handleConfigApply(runCtx, sessCtx, env, writeMsg)
		}

	case wire.TypeTrafficAck:
		c.handleTrafficAck(sessCtx, env, writeMsg)

	case wire.TypeTrafficNack:
		c.handleTrafficNack(env)

	case wire.TypeConnList:
		c.handleConnList(sessCtx, wg, env, writeMsg)

	case wire.TypeAccessLogQuery:
		req, err := wire.DecodeData[wire.AccessLogQuery](env)
		if err != nil {
			c.log.Warn("decode accesslog.query failed", "err", err)
			return
		}
		select {
		case c.accessLogSem <- struct{}{}:
		default:
			if err := writeMsg(sessCtx, wire.TypeAccessLogQueryResp, env.ID, wire.AccessLogQueryResp{
				Error: "too many concurrent access log queries",
			}); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send accesslog.query.resp busy failed", "err", err)
			}
			return
		}
		if wg != nil {
			wg.Add(1)
		}
		go func(id string, q wire.AccessLogQuery) {
			if wg != nil {
				defer wg.Done()
			}
			defer func() { <-c.accessLogSem }()
			defer safego.Recover(c.log, "agent.accesslog_query", "id", id)
			var resp wire.AccessLogQueryResp
			if c.mgr != nil {
				resp = c.mgr.QueryAccessLog(sessCtx, q)
			}
			if err := writeMsg(sessCtx, wire.TypeAccessLogQueryResp, id, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send accesslog.query.resp failed", "err", err)
			}
		}(env.ID, req)

	case wire.TypeDiagRun:
		c.handleDiagRun(sessCtx, wg, env, writeMsg)

	case wire.TypeAccessRulesApply:
		apply, err := wire.DecodeData[wire.AccessRulesApply](env)
		if err != nil {
			c.log.Warn("decode access_rules.apply failed", "err", err)
			return
		}
		// AccessRulesApply.Revision 来自 store/access_rules.go 的 MAX(updated_at)，删除最新规则、删光规则（rev=0）
		// 或套餐用户/模式变更都会导致 rev 下降或不变，因此不做代次比较，保持按入队顺序 latest-wins。
		c.enqueuePolicySnapshot(policyQ, policySnapshotAccessRules, func() { c.mgr.ApplyAccessRules(sessCtx, apply) })

	case wire.TypeOnlineIPPolicy:
		pol, err := wire.DecodeData[wire.OnlineIPPolicy](env)
		if err != nil {
			c.log.Warn("decode online_ip.policy failed", "err", err)
			return
		}
		c.enqueuePolicySnapshotWithRev(policyQ, policySnapshotOnlineIPPolicy, pol.Revision, func() { c.mgr.ApplyOnlineIPPolicy(sessCtx, pol) })

	case wire.TypeOnlineIPKick:
		kick, err := wire.DecodeData[wire.OnlineIPKick](env)
		if err != nil {
			c.log.Warn("decode online_ip.kick failed", "err", err)
			return
		}
		c.enqueuePolicyEvent(policyQ, func() { c.mgr.KickUserIP(sessCtx, kick) })

	case wire.TypeIPBlockApply:
		apply, err := wire.DecodeData[wire.IPBlockApply](env)
		if err != nil {
			c.log.Warn("decode ip_block.apply failed", "err", err)
			return
		}
		c.enqueuePolicySnapshotWithRev(policyQ, policySnapshotIPBlock, apply.Revision, func() { c.mgr.ApplyIPBlocks(sessCtx, apply) })

	case wire.TypeIPListApply:
		apply, err := wire.DecodeData[wire.IPListApply](env)
		if err != nil {
			c.log.Warn("decode ip_list.apply failed", "err", err)
			return
		}
		c.enqueuePolicySnapshotWithRev(policyQ, policySnapshotIPList, apply.Revision, func() { c.mgr.ApplyIPLists(sessCtx, apply) })

	case wire.TypePortGuardApply:
		apply, err := wire.DecodeData[wire.PortGuardApply](env)
		if err != nil {
			c.log.Warn("decode port_guard.apply failed", "err", err)
			return
		}
		// port_guard_manager.go 在同会话收到 PortGuardStateOff 时会重发 ConfirmedRevision（可能小于未确认的 Revision），
		// 因此不做代次比较，保持按入队顺序 latest-wins。
		c.enqueuePolicySnapshot(policyQ, policySnapshotPortGuard, func() { c.mgr.ApplyPortGuard(sessCtx, apply) })

	case wire.TypePortGuardScan:
		reqID := env.ID
		if wg != nil {
			wg.Add(1)
		}
		go func() {
			if wg != nil {
				defer wg.Done()
			}
			defer safego.Recover(c.log, "agent.portguard_scan", "id", reqID)
			var resp wire.PortGuardScanResp
			if c.mgr != nil {
				resp = c.mgr.ScanPortGuard(sessCtx)
			} else {
				resp = wire.PortGuardScanResp{Available: false, Reason: "manager_unavailable"}
			}
			if err := writeMsg(sessCtx, wire.TypePortGuardScanResp, reqID, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send port_guard.scan.resp failed", "id", reqID, "err", err)
			}
		}()

	case wire.TypeConnKill:
		req, err := wire.DecodeData[wire.ConnKill](env)
		if err != nil {
			c.log.Warn("decode conn.kill failed", "err", err)
			return
		}
		c.upgrader.KillDraining(req)
		if c.mgr != nil {
			if len(req.IDs) > 0 {
				c.mgr.Tracker().Kill(req.IDs...)
				c.mgr.KillSnellConns(req.IDs)
			}
			if req.UserID > 0 {
				c.mgr.Tracker().KillUser(req.UserID)
				c.mgr.KillSnellUser(req.UserID)
			}
		}

	case wire.TypeOutboundTest:
		req, err := wire.DecodeData[wire.OutboundTest](env)
		if err != nil {
			c.log.Warn("decode outbound.test failed", "err", err)
			return
		}
		reqID := env.ID
		if wg != nil {
			wg.Add(1)
		}
		go func() {
			if wg != nil {
				defer wg.Done()
			}
			defer safego.Recover(c.log, "agent.outbound_test", "id", reqID)
			var resp wire.OutboundTestResp
			if c.mgr != nil && c.mgr.Outbounds() != nil {
				resp = c.mgr.Outbounds().Test(sessCtx, req)
			} else {
				resp = wire.OutboundTestResp{Tag: req.Tag, OK: false, Error: "outbound manager unavailable"}
			}
			if err := writeMsg(sessCtx, wire.TypeOutboundTestResp, reqID, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send outbound.test.resp failed", "id", reqID, "err", err)
			}
		}()

	case wire.TypeProbeRun:
		c.handleProbeRun(sessCtx, wg, env, writeMsg)

	case wire.TypeLogsTail:
		req, err := wire.DecodeData[wire.LogsTail](env)
		if err != nil {
			c.log.Warn("decode logs.tail failed", "err", err)
			return
		}
		if tailer != nil {
			tailer.Handle(sessCtx, req)
		}

	case wire.TypeUpgrade:
		c.handleUpgrade(runCtx, sessCtx, env, writeMsg)

	case wire.TypeUpgradeResultAck:
		ack, err := wire.DecodeData[wire.UpgradeResultAck](env)
		if err != nil {
			c.log.Warn("decode upgrade.result.ack failed", "err", err)
			return
		}
		if c.cfg != nil && c.cfg.DataDir != "" {
			if _, err := upgrade.AckOutboxExact(c.cfg.DataDir, ack.UpgradeID, ack.TaskUID, ack.DBInstanceID, ack.Phase, ack.Generation); err != nil {
				c.log.Warn("ack upgrade outbox failed",
					"upgrade_id", ack.UpgradeID, "task_uid", ack.TaskUID, "db_instance_id", ack.DBInstanceID, "phase", ack.Phase, "err", err)
			}
		}

	case wire.TypeError:
		e, err := wire.DecodeData[wire.Error](env)
		if err != nil {
			c.log.Warn("decode master error failed", "err", err)
			return
		}
		c.log.Warn("master reported error", "code", e.Code, "message", e.Message)

	default:
		c.log.Warn("ignoring unknown master message type", "type", env.Type)
	}
}

func (c *Client) enqueuePolicySnapshot(policyQ *policyQueue, kind policySnapshotKind, fn func()) {
	c.enqueuePolicySnapshotWithRev(policyQ, kind, 0, fn)
}

func (c *Client) enqueuePolicySnapshotWithRev(policyQ *policyQueue, kind policySnapshotKind, rev int64, fn func()) bool {
	if c.mgr == nil || policyQ == nil {
		return false
	}
	return policyQ.EnqueueSnapshotWithRev(kind, rev, fn)
}

func (c *Client) enqueuePolicyEvent(policyQ *policyQueue, fn func()) {
	if c.mgr == nil || policyQ == nil {
		return
	}
	policyQ.EnqueueEvent(fn)
}

func (c *Client) handleConfigApply(runCtx, sessCtx context.Context, env wire.Envelope, writeMsg writeMsgFunc) {
	done := watchdog.Begin("agent_config_apply")
	defer func() { done(nil) }()
	apply, err := wire.DecodeData[wire.ConfigApply](env)
	if err != nil {
		c.log.Warn("decode config.apply failed", "err", err)
		return
	}
	var res wire.ConfigResult
	if c.mgr != nil {
		// 入站的生命周期绑定在 runCtx 上，避免 WebSocket 断线重连时关闭正在运行的入站。
		res = c.mgr.Apply(runCtx, apply)
	} else {
		res = wire.ConfigResult{
			Revision: apply.Revision,
			OK:       len(apply.Inbounds) == 0,
		}
		if len(apply.Inbounds) > 0 {
			res.Errors = make([]wire.InboundError, 0, len(apply.Inbounds))
			for _, inb := range apply.Inbounds {
				res.Errors = append(res.Errors, wire.InboundError{
					Tag:   inb.Tag,
					Error: "not implemented",
				})
			}
		}
	}
	// M20：仅在配置成功应用时推进对外公告的 revision；失败时保留上一个成功应用的版本，供主控按已应用版本自愈。
	if res.OK {
		c.revision.Store(apply.Revision)
	}
	c.probeMu.Lock()
	c.outbound = apply.Outbound
	c.probeMu.Unlock()
	if c.probeSched != nil {
		c.probeSched.Apply(runCtx, apply.Probes, apply.Outbound)
	}
	if err := writeMsg(sessCtx, wire.TypeConfigResult, env.ID, res); err != nil && sessCtx.Err() == nil {
		c.log.Warn("send config.result failed", "revision", apply.Revision, "err", err)
	}
	if res.OK && upgrade.IsUpgradeChild() {
		c.readyOnce.Do(func() {
			if c.mgr != nil {
				c.mgr.CloseUnusedFDs()
			}
			if err := upgrade.Notify(upgrade.FormatMainPIDReady(os.Getpid())); err != nil {
				c.log.Warn("sd_notify MAINPID/READY failed", "err", err)
			}
			if err := upgrade.SignalParentReady(); err != nil {
				c.log.Warn("signal parent ready failed", "err", err)
			}
			childReady := c.buildChildReadyUpgradeResult()
			if err := writeMsg(sessCtx, wire.TypeUpgradeResult, "", childReady); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send child ready upgrade.result failed", "err", err)
			}
			go c.waitAndReportUpgradeInstalled(runCtx, childReady.UpgradeID)
		})
	}
}

func (c *Client) handleTrafficAck(sessCtx context.Context, env wire.Envelope, writeMsg writeMsgFunc) {
	ack, err := wire.DecodeData[wire.TrafficAck](env)
	if err != nil {
		c.log.Warn("decode traffic.ack failed", "err", err)
		return
	}
	if c.reporter != nil {
		if err := c.reporter.Ack(ack.Seq); err != nil {
			// FA-H-07：ACK 持久化/接管失败提升至 Error 并补齐降级与队列长度上下文，便于 errlog 归并告警。
			c.log.Error("ack traffic failed",
				"seq", ack.Seq,
				"degraded", c.reporter.Degraded(),
				"queue_len", c.reporter.QueueLen(),
				"err", err)
		}
		if c.trafficInFlightSeq.Load() == ack.Seq {
			c.trafficInFlightSeq.Store(0)
		}
		c.trafficNackUntil.Store(0)
		c.notifyTrafficSend()
	}
}

func (c *Client) handleTrafficNack(env wire.Envelope) {
	nack, err := wire.DecodeData[wire.TrafficNack](env)
	if err != nil {
		c.log.Warn("decode traffic.nack failed", "err", err)
		return
	}
	c.log.Warn("master rejected traffic batch",
		"seq", nack.Seq, "reason", nack.Reason,
		"max_items", nack.MaxItems, "max_bytes", nack.MaxBytes)
	if c.reporter == nil {
		return
	}
	res, err := c.reporter.NackResplitEx(nack)
	if err != nil {
		c.log.Error("handle traffic.nack failed", "seq", nack.Seq, "err", err)
	}
	switch {
	case res.Split:
		c.trafficNackUntil.Store(0)
		c.trafficInFlightSeq.Store(0)
		c.notifyTrafficSend()
	case res.Quarantined:
		// R-07：不可拆分批次重试耗尽，已隔离到 rejected 文件并记 Error（同步上报主控 errlog），立即解除队列阻塞。
		c.log.Error("unsplittable traffic batch quarantined after repeated nack",
			"seq", nack.Seq, "reason", nack.Reason, "retries", res.Retries, "rejected_path", res.RejectedPath)
		c.trafficNackUntil.Store(0)
		c.trafficInFlightSeq.Store(0)
		c.notifyTrafficSend()
	case res.Backoff > 0:
		// R-07/T-05：有界指数退避后重发，记录截止时间防止 30s ticker 绕过退避提前重发。
		until := time.Now().Add(res.Backoff).UnixNano()
		c.trafficNackUntil.Store(until)
		seq := nack.Seq
		time.AfterFunc(res.Backoff, func() {
			c.trafficNackUntil.CompareAndSwap(until, 0)
			if c.trafficInFlightSeq.CompareAndSwap(seq, 0) {
				c.notifyTrafficSend()
			}
		})
	}
}

func (c *Client) handleConnList(sessCtx context.Context, wg *sync.WaitGroup, env wire.Envelope, writeMsg writeMsgFunc) {
	req, err := wire.DecodeData[wire.ConnList](env)
	if err != nil {
		c.log.Warn("decode conn.list failed", "err", err)
		return
	}
	run := func() {
		defer safego.Recover(c.log, "agent.conn_list", "id", env.ID)
		started := time.Now()
		var snapshot, router, forward, tcpInfo, sorting, encodeRows, snellScan, targets time.Duration
		var routerCount, forwardCount, snellCount int
		resp := wire.ConnListResp{Conns: []wire.ConnInfo{}}
		if c.mgr != nil {
			tracked, timing := c.mgr.Tracker().ListTimed(req.UserID)
			snapshot, router, forward, tcpInfo, sorting = timing.Snapshot, timing.Router, timing.Forward, timing.TCPInfo, timing.Sort
			routerCount, forwardCount = len(tracked)-timing.Forwards, timing.Forwards
			phase := time.Now()
			if len(tracked) > 0 {
				resp.Conns = make([]wire.ConnInfo, 0, len(tracked))
				for _, ci := range tracked {
					resp.Conns = append(resp.Conns, wire.ConnInfo{
						ID:            ci.ID,
						UpstreamLocal: ci.UpstreamLocal,
						UserID:        ci.UserID,
						InboundTag:    ci.InboundTag,
						Network:       ci.Network,
						Source:        ci.Source,
						Destination:   ci.Destination,
						Start:         ci.Start,
						Up:            ci.Up,
						Down:          ci.Down,
					})
				}
			}
			encodeRows = time.Since(phase)
			phase = time.Now()
			snellRows := c.mgr.ListSnellConns(req.UserID)
			snellScan = time.Since(phase)
			snellCount = len(snellRows)
			phase = time.Now()
			resp.Conns = append(resp.Conns, snellRows...)
			resp.Targets, resp.TargetsTruncated = c.mgr.SnellTargets(snellRows)
			targets = time.Since(phase)
		}
		resp.Conns = append(resp.Conns, c.upgrader.DrainingConns(req.UserID)...)
		writeStart := time.Now()
		if err := writeMsg(sessCtx, wire.TypeConnListResp, env.ID, resp); err != nil && sessCtx.Err() == nil {
			c.log.Warn("send conn.list.resp failed", "err", err)
		}
		if total := time.Since(started); total > time.Second {
			now := time.Now().Unix()
			last := c.connListSlowAt.Load()
			if now-last >= 60 && c.connListSlowAt.CompareAndSwap(last, now) {
				c.log.Info("slow conn.list", "total_ms", total.Milliseconds(),
					"router_count", routerCount, "forward_count", forwardCount,
					"snell_count", snellCount, "target_count", len(resp.Targets),
					"tracker_snapshot_ms", snapshot.Milliseconds(), "router_ms", router.Milliseconds(),
					"forward_ms", forward.Milliseconds(), "tcp_info_ms", tcpInfo.Milliseconds(),
					"sort_ms", sorting.Milliseconds(), "rows_ms", encodeRows.Milliseconds(),
					"snell_scan_ms", snellScan.Milliseconds(), "snell_targets_ms", targets.Milliseconds(),
					"write_ms", time.Since(writeStart).Milliseconds())
			}
		}
	}
	// DIAGFIX-A3：异步执行 conn.list，避免在 WS readLoop 上被 Snell socket 枚举或 writeMu 争用阻塞 Pong 与其他消息。
	if c.connListSem == nil {
		run()
		return
	}
	select {
	case c.connListSem <- struct{}{}:
	default:
		// 并发查询已满时直接返回空响应或跳过，避免堆积 goroutine
		c.log.Debug("conn.list concurrency limit reached, dropping request", "id", env.ID)
		return
	}
	if wg != nil {
		wg.Add(1)
	}
	go func() {
		if wg != nil {
			defer wg.Done()
		}
		defer func() { <-c.connListSem }()
		run()
	}()
}

func (c *Client) handleDiagRun(sessCtx context.Context, wg *sync.WaitGroup, env wire.Envelope, writeMsg writeMsgFunc) {
	req, err := wire.DecodeData[wire.DiagRun](env)
	if err != nil {
		c.log.Warn("decode diag.run failed", "err", err)
		return
	}
	if wg != nil {
		wg.Add(1)
	}
	go func(id string, q wire.DiagRun) {
		if wg != nil {
			defer wg.Done()
		}
		defer safego.Recover(c.log, "agent.diag_run", "id", id)
		deps := diag.Deps{
			AgentVersion:      c.agentVersion,
			ProtocolVersion:   c.protocolVersion,
			HasMasterClock:    c.hasMasterClock.Load(),
			MasterClockOffset: time.Duration(c.masterClockOffsetMs.Load()) * time.Millisecond,
		}
		if c.mgr != nil {
			deps.ManagerSnap = c.mgr.DiagSnapshot()
		} else if c.cfg != nil {
			deps.ManagerSnap.DataDir = c.cfg.DataDir
			deps.ManagerSnap.AccessLogDir = c.cfg.AccessLogDir
		}
		resp := diag.Run(sessCtx, q, deps)
		if err := writeMsg(sessCtx, wire.TypeDiagRunResp, id, resp); err != nil && sessCtx.Err() == nil {
			c.log.Warn("send diag.run.resp failed", "err", err)
		}
	}(env.ID, req)
}

func (c *Client) handleProbeRun(sessCtx context.Context, wg *sync.WaitGroup, env wire.Envelope, writeMsg writeMsgFunc) {
	req, err := wire.DecodeData[wire.ProbeRun](env)
	if err != nil {
		c.log.Warn("decode probe.run failed", "err", err)
		return
	}
	reqID := env.ID
	c.probeMu.Lock()
	out := c.outbound
	c.probeMu.Unlock()
	if wg != nil {
		wg.Add(1)
	}
	go func() {
		if wg != nil {
			defer wg.Done()
		}
		defer safego.Recover(c.log, "agent.probe_run", "id", reqID)
		switch req.Kind {
		case wire.ProbeKindRealityDest:
			resp := probe.RunReality(sessCtx, req, out)
			if err := writeMsg(sessCtx, wire.TypeProbeRunResp, reqID, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send probe.run.resp failed", "id", reqID, "err", err)
			}
		case wire.ProbeKindRelayListen:
			var lreq wire.RelayListenReq
			if req.RelayListen != nil {
				lreq = *req.RelayListen
			}
			resp := c.relayListener.Start(sessCtx, lreq)
			if err := writeMsg(sessCtx, wire.TypeProbeRunResp, reqID, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send probe.run.resp failed", "id", reqID, "err", err)
			}
		case wire.ProbeKindRelayDial:
			var dreq wire.RelayDialReq
			if req.RelayDial != nil {
				dreq = *req.RelayDial
			}
			resp := probe.RunRelayDial(sessCtx, dreq)
			if err := writeMsg(sessCtx, wire.TypeProbeRunResp, reqID, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send probe.run.resp failed", "id", reqID, "err", err)
			}
		case wire.ProbeKindPortCheck:
			var zTCP, zUDP map[int]bool
			if c.mgr != nil {
				zTCP, zUDP = c.mgr.ZProxyListeningPorts()
			}
			resp := probe.RunPortCheck(sessCtx, req, probe.PortCheckDeps{
				ZProxyTCP: zTCP,
				ZProxyUDP: zUDP,
			})
			if err := writeMsg(sessCtx, wire.TypeProbeRunResp, reqID, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send probe.run.resp failed", "id", reqID, "err", err)
			}
		case wire.ProbeKindTCPDial:
			resp := probe.RunTCPDial(sessCtx, req)
			if err := writeMsg(sessCtx, wire.TypeProbeRunResp, reqID, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send probe.run.resp failed", "id", reqID, "err", err)
			}
		default:
			if err := writeMsg(sessCtx, wire.TypeError, reqID, wire.Error{
				Code:    "unsupported_probe_kind",
				Message: fmt.Sprintf("unsupported probe kind: %s", req.Kind),
			}); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send probe error failed", "id", reqID, "err", err)
			}
		}
	}()
}

func (c *Client) setActiveUpgrade(id int64, taskUID string) {
	c.activeUpgradeMu.Lock()
	c.activeUpgradeID = id
	c.activeUpgradeTaskUID = taskUID
	c.activeUpgradeMu.Unlock()
}

func (c *Client) clearActiveUpgrade() {
	c.activeUpgradeMu.Lock()
	c.activeUpgradeID = 0
	c.activeUpgradeTaskUID = ""
	c.activeUpgradeMu.Unlock()
}

func (c *Client) currentActiveUpgrade() (int64, string) {
	c.activeUpgradeMu.Lock()
	defer c.activeUpgradeMu.Unlock()
	return c.activeUpgradeID, c.activeUpgradeTaskUID
}

// buildChildReadyUpgradeResult 构造平滑切换子进程的 ready 上报消息，携带实际运行二进制摘要与代次（R6-02）。
func (c *Client) buildChildReadyUpgradeResult() wire.UpgradeResult {
	runningSHA, _ := upgrade.RunningBinarySHA256()
	return wire.UpgradeResult{
		UpgradeID:    upgrade.UpgradeChildID(),
		TaskUID:      upgrade.UpgradeChildTaskUID(),
		DBInstanceID: upgrade.UpgradeChildDBInstanceID(),
		BinarySHA256: runningSHA,
		Generation:   upgrade.UpgradeChildGeneration(),
		OK:           true,
		Version:      c.agentVersion,
		Phase:        wire.UpgradePhaseReady,
	}
}

// buildOpenRCInstalledUpgradeResult 构造 OpenRC 父进程在落盘替换后上报的 installed 消息，
// 从刚提交的 state.json 读取目标二进制摘要与代次（R6-02）。
func (c *Client) buildOpenRCInstalledUpgradeResult(req wire.Upgrade) wire.UpgradeResult {
	res := wire.UpgradeResult{
		UpgradeID:    req.UpgradeID,
		TaskUID:      req.TaskUID,
		DBInstanceID: req.DBInstanceID,
		OK:           true,
		Version:      req.Version,
		Phase:        wire.UpgradePhaseInstalled,
	}
	if c.cfg != nil && c.cfg.DataDir != "" {
		if st, ok, err := upgrade.LoadState(c.cfg.DataDir); err == nil && ok {
			if st.TargetSHA256 != "" {
				res.BinarySHA256 = st.TargetSHA256
			}
			if st.Generation != "" {
				res.Generation = st.Generation
			}
		}
	}
	if res.BinarySHA256 == "" && req.ExpectedSHA256 != "" {
		res.BinarySHA256 = req.ExpectedSHA256
	}
	return res
}

func newUpgradeFailedResult(req wire.Upgrade, errMsg string) wire.UpgradeResult {
	return wire.UpgradeResult{
		UpgradeID:    req.UpgradeID,
		TaskUID:      req.TaskUID,
		DBInstanceID: req.DBInstanceID,
		OK:           false,
		Version:      req.Version,
		Phase:        wire.UpgradePhaseFailed,
		Error:        errMsg,
	}
}

func (c *Client) handleUpgrade(runCtx, sessCtx context.Context, env wire.Envelope, writeMsg writeMsgFunc) {
	req, err := wire.DecodeData[wire.Upgrade](env)
	if err != nil {
		c.log.Warn("decode upgrade failed", "err", err)
		return
	}
	reqID := env.ID
	if c.upgrader == nil {
		_ = writeMsg(sessCtx, wire.TypeUpgradeResult, reqID, newUpgradeFailedResult(req, "upgrader not configured"))
		return
	}
	if !c.upgradeInProgress.CompareAndSwap(false, true) {
		_ = writeMsg(sessCtx, wire.TypeUpgradeResult, reqID, newUpgradeFailedResult(req, "upgrade already in progress"))
		return
	}
	c.setActiveUpgrade(req.UpgradeID, req.TaskUID)
	c.drainWG.Add(1)
	go c.runUpgrade(runCtx, sessCtx, reqID, req, writeMsg)
}

func (c *Client) wakeSwitch() {
	select {
	case c.switchWakeCh <- struct{}{}:
	default:
	}
}

func (c *Client) stashPendingUpgradeResult(res wire.UpgradeResult) {
	c.pendingUpResMu.Lock()
	cp := res
	c.pendingUpRes = &cp
	c.pendingUpResMu.Unlock()
}

func (c *Client) takePendingUpgradeResult() *wire.UpgradeResult {
	c.pendingUpResMu.Lock()
	res := c.pendingUpRes
	c.pendingUpRes = nil
	c.pendingUpResMu.Unlock()
	return res
}

func (c *Client) runUpgrade(
	runCtx context.Context,
	sessCtx context.Context,
	reqID string,
	req wire.Upgrade,
	writeMsg writeMsgFunc,
) {
	defer c.drainWG.Done()
	reportFail := func(err error) {
		cleanErr := logx.SanitizeError("agent_upgrade", err.Error(), 512)
		res := wire.UpgradeResult{
			UpgradeID:    req.UpgradeID,
			TaskUID:      req.TaskUID,
			DBInstanceID: req.DBInstanceID,
			OK:           false,
			Version:      req.Version,
			Phase:        wire.UpgradePhaseFailed,
			Error:        cleanErr,
		}
		// FA-J-09 / M07 / FR9-J：failed 终态落盘持久 outbox，同时立即尝试直接发送一次（与 outbox 投递幂等，由 ACK 去重），
		// 不再只依赖 FlushUpgradeOutbox，避免 state.json 异常时阻断失败结果即时送达。
		enqueued := false
		if req.UpgradeID > 0 && c.cfg != nil && c.cfg.DataDir != "" {
			if oerr := upgrade.EnqueueOutbox(c.cfg.DataDir, upgrade.OutboxEntry{
				UpgradeID:    req.UpgradeID,
				TaskUID:      req.TaskUID,
				DBInstanceID: req.DBInstanceID,
				OK:           false,
				Version:      req.Version,
				Phase:        wire.UpgradePhaseFailed,
				Error:        cleanErr,
			}); oerr != nil {
				c.log.Warn("enqueue failed upgrade outbox failed", "upgrade_id", req.UpgradeID, "task_uid", req.TaskUID, "err", oerr)
			} else {
				enqueued = true
				c.wakeOutboxRetry()
			}
		}
		curCtx, curWrite := c.getActiveSession()
		if curWrite == nil {
			curCtx, curWrite = sessCtx, writeMsg
		}
		if curWrite == nil || curWrite(curCtx, wire.TypeUpgradeResult, reqID, res) != nil {
			if !enqueued {
				c.stashPendingUpgradeResult(res)
			}
		}
	}
	defer func() {
		if r := recover(); r != nil {
			safego.LogPanic(c.log, "agent.upgrade", r, "upgrade_id", req.UpgradeID, "version", req.Version)
			reportFail(fmt.Errorf("upgrade panic: %v", r))
			c.draining.Store(false)
			c.switching.Store(false)
			c.clearActiveUpgrade()
			c.upgradeInProgress.Store(false)
			c.wakeSwitch()
		}
	}()

	c.log.Info("starting agent upgrade", "upgrade_id", req.UpgradeID, "target_version", req.Version, "url", sanitizeURLForLog(req.URL))
	newBin, err := c.upgrader.DownloadAndVerify(runCtx, req)
	if err != nil {
		c.log.Error("agent upgrade download/verify failed", "upgrade_id", req.UpgradeID, "version", req.Version, "err", err)
		reportFail(err)
		c.clearActiveUpgrade()
		c.upgradeInProgress.Store(false)
		return
	}
	if err := c.upgrader.SelfTest(runCtx, newBin, req.Version); err != nil {
		c.log.Error("agent upgrade self-test failed", "upgrade_id", req.UpgradeID, "version", req.Version, "err", err)
		reportFail(err)
		c.clearActiveUpgrade()
		c.upgradeInProgress.Store(false)
		return
	}

	// 排空上次失败切换可能遗留在 switchWakeCh 中的陈旧信号，避免旧进程在切换中途提前重连踢掉新进程 WS。
	select {
	case <-c.switchWakeCh:
	default:
	}
	// R4-H10：冻结采样与发送入口并等待在途操作到达同步点，再进入切换预封账。
	c.FreezeTrafficForSwitchover()
	err = c.upgrader.SwitchoverWithMeta(runCtx, newBin, req.Version, upgrade.SwitchoverMeta{
		UpgradeID:    req.UpgradeID,
		TaskUID:      req.TaskUID,
		DBInstanceID: req.DBInstanceID,
	}, func() {
		// OpenRC / procd 下父进程仍持有活跃 WS，在排空退出前先上报 installed（R6-02：携带刚提交的目标摘要与代次）
		if os.Getenv("ZPROXY_OPENRC") == "1" || os.Getenv("ZPROXY_PROCD") == "1" {
			curCtx, curWrite := c.getActiveSession()
			if curWrite == nil {
				curCtx, curWrite = sessCtx, writeMsg
			}
			if curWrite != nil {
				_ = curWrite(curCtx, wire.TypeUpgradeResult, reqID, c.buildOpenRCInstalledUpgradeResult(req))
			}
		}
		c.draining.Store(true)
		c.wakeSwitch()
	})
	if err != nil {
		var postErr *upgrade.PostSwitchoverError
		if errors.As(err, &postErr) {
			// FA-H-05 / FA-J-01：新版本安装与停监听已不可逆提交，FlushTraffic 失败不得向主控误报 failed
			// 或复位接收新升级，记录 Error 日志后继续走 onUpgradeExit 正常退出，交由新进程或 supervise-daemon 接管。
			c.log.Error("post-switchover traffic flush failed; proceeding to exit for new agent takeover",
				"upgrade_id", req.UpgradeID, "target_version", req.Version, "mode", postErr.Mode, "err", postErr.Err)
		} else {
			c.log.Error("agent upgrade switchover failed", "upgrade_id", req.UpgradeID, "target_version", req.Version, "err", err)
			reportFail(err)
			c.draining.Store(false)
			c.switching.Store(false)
			c.clearActiveUpgrade()
			c.upgradeInProgress.Store(false)
			c.wakeSwitch()
			return
		}
	}

	c.log.Info("old agent finished draining after upgrade, exiting")
	if c.onUpgradeExit != nil {
		c.onUpgradeExit()
	}
}
