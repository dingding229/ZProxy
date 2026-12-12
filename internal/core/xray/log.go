package xray

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xraylog "github.com/xtls/xray-core/common/log"

	"zproxy/internal/core/ipblock"
	"zproxy/internal/logx"
)

var (
	logInitOnce    sync.Once
	logSink        atomic.Pointer[slog.Logger]
	logIPBlocker   atomic.Pointer[ipblock.Blocker]
	xrayLogLimiter = logx.NewRateLimiter(time.Minute, 256)

	// uuidPattern matches standard RFC 4122 UUIDs so Xray log lines never leak user UUIDs.
	uuidPattern = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
)

func setLogIPBlocker(b *ipblock.Blocker) {
	logIPBlocker.Store(b)
}

type slogBridge struct{}

func (slogBridge) Handle(msg xraylog.Message) {
	switch m := msg.(type) {
	case *xraylog.GeneralMessage:
		var lvl slog.Level
		switch m.Severity {
		case xraylog.Severity_Error:
			lvl = slog.LevelError
		case xraylog.Severity_Warning:
			lvl = slog.LevelWarn
		case xraylog.Severity_Info:
			lvl = slog.LevelDebug
		default:
			// Debug-level Xray logs are dropped to avoid noise.
			return
		}
		l := logSink.Load()
		if l == nil || !l.Enabled(context.Background(), lvl) {
			return
		}
		var suppressed int64
		if lvl >= slog.LevelWarn {
			var allowed bool
			allowed, suppressed = xrayLogLimiter.Allow(xrayRateLimitKey(m.Severity, m.Content))
			if !allowed {
				return
			}
		}
		text := sanitizeLogText(m.String())
		if suppressed > 0 {
			l.Log(context.Background(), lvl, "xray", "detail", text, "suppressed", suppressed)
		} else {
			l.Log(context.Background(), lvl, "xray", "detail", text)
		}
	case *xraylog.AccessMessage:
		// 仅统计 Xray 明确拒绝且原因为用户凭据无效的失败（排除 REALITY 回落、TLS/HTTP 探测与空断连）。
		if m.Status == xraylog.AccessRejected {
			if b := logIPBlocker.Load(); b != nil && isXrayAuthFailReason(m.Reason) {
				if ip, ok := parseXraySourceIP(m.From); ok {
					b.RecordAuthFail(ip, 0)
				}
			}
		}
	default:
		// Ignore unknown/verbose log message types.
	}
}

func xrayRateLimitKey(sev xraylog.Severity, content any) string {
	var raw string
	switch v := content.(type) {
	case string:
		raw = v
	case error:
		if v != nil {
			raw = v.Error()
		}
	default:
		if sev == xraylog.Severity_Error {
			return "E:other"
		}
		return "W:other"
	}
	if idx := strings.IndexByte(raw, ':'); idx > 0 && idx <= 48 {
		raw = raw[:idx]
	} else if len(raw) > 48 {
		raw = raw[:48]
	}
	if sev == xraylog.Severity_Error {
		return "E:" + raw
	}
	return "W:" + raw
}

func sanitizeLogText(s string) string {
	s = uuidPattern.ReplaceAllString(s, "***")
	if strings.Contains(strings.ToLower(s), "password") {
		return "[redacted]"
	}
	return s
}

func isXrayAuthFailReason(reason any) bool {
	if reason == nil {
		return false
	}
	s := strings.ToLower(fmt.Sprint(reason))
	if strings.Contains(s, "fallback") || strings.Contains(s, "eof") || strings.Contains(s, "tls") || strings.Contains(s, "timeout") {
		return false
	}
	return strings.Contains(s, "invalid user") ||
		strings.Contains(s, "invalid password") ||
		strings.Contains(s, "invalid key") ||
		strings.Contains(s, "user not found")
}

func parseXraySourceIP(from any) (netip.Addr, bool) {
	if from == nil {
		return netip.Addr{}, false
	}
	s := strings.TrimSpace(fmt.Sprint(from))
	for _, prefix := range []string{"tcp:", "udp:", "unix:"} {
		s = strings.TrimPrefix(s, prefix)
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return ip.Unmap(), true
	}
	return netip.Addr{}, false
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
