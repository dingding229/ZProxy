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

func (c *Client) startLogReportWorker(
	sessCtx context.Context,
	wg *sync.WaitGroup,
	masterCaps []string,
	writeMsg writeMsgFunc,
) {
	if c.logReporter == nil {
		return
	}
	// 仅在主控通过 Welcome.Capabilities 声明支持 log.report.v1 时上报，避免旧主控刷屏警告。
	if !slices.Contains(masterCaps, wire.CapLogReport) {
		return
	}

	flush := func() {
		items, dropped, _ := c.logReporter.DrainBatch(logreport.MaxBatchEncodedBytes)
		if len(items) == 0 && dropped == 0 {
			return
		}
		if err := writeMsg(sessCtx, wire.TypeLogReport, "", wire.LogReport{
			Items:   items,
			Dropped: dropped,
		}); err != nil {
			// 发送失败时放回缓冲，等待重连补发
			c.logReporter.Requeue(items, dropped)
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		// 连上后立即补发断线期间缓存的错误
		flush()
		ticker := time.NewTicker(defaultLogReportInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				flush()
			}
		}
	}()
}
