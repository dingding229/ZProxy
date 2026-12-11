package logreport

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestAgentLogReportCollector(t *testing.T) {
	col := New(2)
	logger := slog.New(col.Handler())

	logger.Info("ignored info")
	logger.Warn("connect to 1.2.3.4:443 failed", "component", "dial", "token", "secret123")
	logger.Warn("connect to 5.6.7.8:443 failed", "component", "dial")
	logger.Error("second unique error", "component", "snell")
	logger.Error("third unique error overflows cap", "component", "nft")

	items, dropped := col.Drain()
	if dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
	if len(items) != 2 {
		t.Fatalf("len(items) = %d, want 2", len(items))
	}
	var dialCount int64
	for _, it := range items {
		if strings.Contains(it.Detail, "secret123") {
			t.Fatalf("token leaked in agent log report: %s", it.Detail)
		}
		if it.Component == "dial" {
			dialCount = it.Count
		}
	}
	if dialCount != 2 {
		t.Fatalf("dialCount = %d, want 2", dialCount)
	}

	col.Requeue(items, dropped)
	items2, dropped2 := col.Drain()
	if len(items2) != 2 || dropped2 != 1 {
		t.Fatalf("after requeue: len=%d dropped=%d", len(items2), dropped2)
	}
}

func TestAgentLogReportChunking128KB(t *testing.T) {
	col := New(200)
	// 写入 150 条各带 4KB detail 的不同错误（含大量需 JSON 转义的引号/换行）
	bigDetail := strings.Repeat(`"line\n"`, 512)
	for i := 0; i < 150; i++ {
		col.Record(wire.LogReportItem{
			Level:     "error",
			Component: fmt.Sprintf("comp-%c-%c", 'a'+(i/26), 'a'+(i%26)),
			Message:   fmt.Sprintf("unique failure alpha-%c%c", 'a'+(i/26), 'a'+(i%26)),
			Detail:    bigDetail,
		})
	}

	totalDrained := 0
	batches := 0
	for {
		items, dropped, hasMore := col.DrainBatch(MaxBatchEncodedBytes)
		if len(items) == 0 {
			break
		}
		batches++
		totalDrained += len(items)
		for _, it := range items {
			if len(it.Detail) > MaxDetailBytes {
				t.Fatalf("detail len = %d, want <= %d", len(it.Detail), MaxDetailBytes)
			}
		}
		raw, err := wire.Encode(wire.TypeLogReport, "", wire.LogReport{Items: items, Dropped: dropped})
		if err != nil {
			t.Fatalf("encode batch: %v", err)
		}
		if len(raw) > MaxBatchEncodedBytes {
			t.Fatalf("batch %d encoded size = %d, exceeds %d", batches, len(raw), MaxBatchEncodedBytes)
		}
		if !hasMore {
			break
		}
	}
	if totalDrained != 150 {
		t.Fatalf("totalDrained = %d, want 150", totalDrained)
	}
	if batches < 2 {
		t.Fatalf("expected multiple batches for 150x2KB items, got %d", batches)
	}
}
