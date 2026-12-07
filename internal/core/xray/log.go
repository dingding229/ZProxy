package xray

import (
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	xraylog "github.com/xtls/xray-core/common/log"
)

var (
	logInitOnce sync.Once
	logSink     atomic.Pointer[slog.Logger]

	// uuidPattern matches standard RFC 4122 UUIDs so Xray log lines never leak user UUIDs.
	uuidPattern = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
)

type slogBridge struct{}

func (slogBridge) Handle(msg xraylog.Message) {
	l := logSink.Load()
	if l == nil {
		return
	}
	switch m := msg.(type) {
	case *xraylog.GeneralMessage:
		text := sanitizeLogText(m.String())
		switch m.Severity {
		case xraylog.Severity_Error:
			l.Error("xray", "detail", text)
		case xraylog.Severity_Warning:
			l.Warn("xray", "detail", text)
		case xraylog.Severity_Info:
			l.Debug("xray", "detail", text)
		default:
			// Debug-level Xray logs are dropped to avoid noise.
		}
	case *xraylog.AccessMessage:
		// Access logging is handled by ZProxy's own Router/Tracker.
	default:
		// Ignore unknown/verbose log message types.
	}
}

func sanitizeLogText(s string) string {
	s = uuidPattern.ReplaceAllString(s, "***")
	if strings.Contains(strings.ToLower(s), "password") {
		return "[redacted]"
	}
	return s
}

// initLogBridge routes Xray's global log handler to slog (or silences it when l is nil).
func initLogBridge(l *slog.Logger) {
	if l != nil {
		logSink.Store(l)
	}
	logInitOnce.Do(func() {
		xraylog.RegisterHandler(slogBridge{})
	})
}
