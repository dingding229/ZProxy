package xray

import (
	"io"
	"log/slog"
	"testing"

	xraylog "github.com/xtls/xray-core/common/log"
)

func BenchmarkXrayLogBridgeDroppedInfo(b *testing.B) {
	prev := logSink.Load()
	defer logSink.Store(prev)
	logSink.Store(slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})))

	msg := &xraylog.GeneralMessage{
		Severity: xraylog.Severity_Info,
		Content:  "proxy/vless/inbound: accepted connection from 198.51.100.1:44321 for user 11111111-2222-3333-4444-555555555555",
	}
	br := slogBridge{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		br.Handle(msg)
	}
}

func BenchmarkXrayLogBridgeBurstWarn(b *testing.B) {
	prev := logSink.Load()
	defer logSink.Store(prev)
	logSink.Store(slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})))

	msg := &xraylog.GeneralMessage{
		Severity: xraylog.Severity_Warning,
		Content:  "proxy/vless/inbound: invalid request from 198.51.100.2:50001: failed to read header",
	}
	br := slogBridge{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		br.Handle(msg)
	}
}
