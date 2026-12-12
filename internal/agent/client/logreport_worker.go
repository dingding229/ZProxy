package client

import (
	"context"
	"slices"
	"sync"
	"time"

	"zproxy/internal/agent/logreport"
	"zproxy/internal/wire"
)

const defaultLogReportInterval = 10 * time.Second

// WithLogReporter 注入 Agent 错误日志收集器（LOG1），用于按 10 秒周期上报 Warn/Error 到主控。
func WithLogReporter(r *logreport.Collector) Option {
	return func(c *Client) {
		c.logReporter = r
	}
}

// sendOrReconnect 发送上报消息；写失败时先执行可选的 onFail 回调（放回已消费增量），
// 并在会话尚未结束时记 Warn 且调用 sessCancel()+closeAbort() 触发立即重连（X02 / A05）。
func (c *Client) sendOrReconnect(
	runCtx, sessCtx context.Context,
	writeMsg writeMsgFunc,
	sessCancel context.CancelFunc,
	closeAbort func(),
	msgType wire.Type,
	label string,
	payload any,
	onFail func(),
) bool {
	if err := writeMsg(sessCtx, msgType, "", payload); err != nil {
		if onFail != nil {
			onFail()
		}
		if runCtx.Err() == nil && sessCtx.Err() == nil {
			c.log.Warn("send "+label+" failed, reconnecting", "err", err)
		}
		if sessCtx.Err() == nil {
			if sessCancel != nil {
				sessCancel()
			}
			if closeAbort != nil {
				closeAbort()
			}
		}
		return false
	}
	return true
}

// startAuxReportWorker 将同为 10 秒周期的 ip_block / ip_list / log_report 合并到单个 ticker 协程，
// 无增量数据时不发包，大幅减少 Agent 空载唤醒与 goroutine 数。
// X02 / A05：任一路写失败时放回已消费增量，并在会话未结束时触发 sessCancel()+closeAbort() 立即重连。
func (c *Client) startAuxReportWorker(
	runCtx, sessCtx context.Context,
	wg *sync.WaitGroup,
	masterCaps []string,
	includeIPBlock bool,
	includeIPList bool,
	writeMsg writeMsgFunc,
	sessCancel context.CancelFunc,
	closeAbort func(),
) {
	includeLogs := c.logReporter != nil && slices.Contains(masterCaps, wire.CapLogReport)
	if c.mgr == nil {
		includeIPBlock = false
		includeIPList = false
	}
	if !includeIPBlock && !includeIPList && !includeLogs {
		return
	}

	flushLogs := func() bool {
		if !includeLogs {
			return true
		}
		const maxBatchesPerTick = 4
		for i := 0; i < maxBatchesPerTick; i++ {
			items, dropped, hasMore := c.logReporter.DrainBatch(logreport.MaxBatchEncodedBytes)
			if len(items) == 0 && dropped == 0 {
				return true
			}
			ok := c.sendOrReconnect(
				runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
				wire.TypeLogReport, "log.report",
				wire.LogReport{Items: items, Dropped: dropped},
				func() { c.logReporter.Requeue(items, dropped) },
			)
			if !ok {
				return false
			}
			if !hasMore {
				return true
			}
		}
		return true
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		// 连上后立即补发断线期间缓存的错误日志与初始 IP 名单状态
		if !flushLogs() {
			return
		}
		if includeIPList {
			if rep, ok := c.mgr.CollectIPListReport(true); ok {
				if !c.sendOrReconnect(
					runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
					wire.TypeIPListReport, "initial ip_list.report", rep,
					func() { c.mgr.RequeueIPListReport(rep) },
				) {
					return
				}
			}
		}

		ticker := time.NewTicker(defaultLogReportInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				if !flushLogs() {
					return
				}
				if includeIPBlock {
					if rep, ok := c.mgr.CollectIPBlockReport(sessCtx); ok {
						if !c.sendOrReconnect(
							runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
							wire.TypeIPBlockReport, "ip_block.report", rep,
							func() { c.mgr.RequeueIPBlockReport(rep) },
						) {
							return
						}
					}
				}
				if includeIPList {
					if rep, ok := c.mgr.CollectIPListReport(false); ok {
						if !c.sendOrReconnect(
							runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
							wire.TypeIPListReport, "ip_list.report", rep,
							func() { c.mgr.RequeueIPListReport(rep) },
						) {
							return
						}
					}
				}
			}
		}
	}()
}
