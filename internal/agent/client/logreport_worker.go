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

// startAuxReportWorker 将同为 10 秒周期的 ip_block / ip_list / log_report 合并到单个 ticker 协程，
// 无增量数据时不发包，大幅减少 Agent 空载唤醒与 goroutine 数。
// X02：任一路写失败时放回已消费增量，并在会话未结束时触发 sessCancel()+closeAbort() 立即重连。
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

	abortSession := func(kind string, err error) {
		if runCtx.Err() == nil {
			c.log.Debug("send "+kind+" failed; aborting session to reconnect", "err", err)
		}
		if sessCtx.Err() == nil {
			if sessCancel != nil {
				sessCancel()
			}
			if closeAbort != nil {
				closeAbort()
			}
		}
	}

	flushLogs := func() bool {
		if !includeLogs {
			return true
		}
		items, dropped, _ := c.logReporter.DrainBatch(logreport.MaxBatchEncodedBytes)
		if len(items) == 0 && dropped == 0 {
			return true
		}
		if err := writeMsg(sessCtx, wire.TypeLogReport, "", wire.LogReport{
			Items:   items,
			Dropped: dropped,
		}); err != nil {
			c.logReporter.Requeue(items, dropped)
			abortSession("log.report", err)
			return false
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
				if err := writeMsg(sessCtx, wire.TypeIPListReport, "", rep); err != nil {
					c.mgr.RequeueIPListReport(rep)
					abortSession("initial ip_list.report", err)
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
						if err := writeMsg(sessCtx, wire.TypeIPBlockReport, "", rep); err != nil {
							c.mgr.RequeueIPBlockReport(rep)
							abortSession("ip_block.report", err)
							return
						}
					}
				}
				if includeIPList {
					if rep, ok := c.mgr.CollectIPListReport(false); ok {
						if err := writeMsg(sessCtx, wire.TypeIPListReport, "", rep); err != nil {
							c.mgr.RequeueIPListReport(rep)
							abortSession("ip_list.report", err)
							return
						}
					}
				}
			}
		}
	}()
}
