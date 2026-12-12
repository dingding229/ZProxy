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
func (c *Client) startAuxReportWorker(
	runCtx, sessCtx context.Context,
	wg *sync.WaitGroup,
	masterCaps []string,
	includeIPBlock bool,
	includeIPList bool,
	writeMsg writeMsgFunc,
) {
	includeLogs := c.logReporter != nil && slices.Contains(masterCaps, wire.CapLogReport)
	if c.mgr == nil {
		includeIPBlock = false
		includeIPList = false
	}
	if !includeIPBlock && !includeIPList && !includeLogs {
		return
	}

	flushLogs := func() {
		if !includeLogs {
			return
		}
		items, dropped, _ := c.logReporter.DrainBatch(logreport.MaxBatchEncodedBytes)
		if len(items) == 0 && dropped == 0 {
			return
		}
		if err := writeMsg(sessCtx, wire.TypeLogReport, "", wire.LogReport{
			Items:   items,
			Dropped: dropped,
		}); err != nil {
			c.logReporter.Requeue(items, dropped)
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		// 连上后立即补发断线期间缓存的错误日志与初始 IP 名单状态
		flushLogs()
		if includeIPList {
			if rep, ok := c.mgr.CollectIPListReport(true); ok {
				if err := writeMsg(sessCtx, wire.TypeIPListReport, "", rep); err != nil {
					if runCtx.Err() == nil {
						c.log.Debug("send initial ip_list.report failed", "err", err)
					}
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
				flushLogs()
				if includeIPBlock {
					if rep, ok := c.mgr.CollectIPBlockReport(sessCtx); ok {
						if err := writeMsg(sessCtx, wire.TypeIPBlockReport, "", rep); err != nil {
							if runCtx.Err() == nil {
								c.log.Debug("send ip_block.report failed", "err", err)
							}
							return
						}
					}
				}
				if includeIPList {
					if rep, ok := c.mgr.CollectIPListReport(false); ok {
						if err := writeMsg(sessCtx, wire.TypeIPListReport, "", rep); err != nil {
							if runCtx.Err() == nil {
								c.log.Debug("send ip_list.report failed", "err", err)
							}
							return
						}
					}
				}
			}
		}
	}()
}
