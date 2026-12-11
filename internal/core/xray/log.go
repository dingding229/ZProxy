package xray

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	xraylog "github.com/xtls/xray-core/common/log"

	"zproxy/internal/core/ipblock"
)

var (
	logInitOnce   sync.Once
	logSink       atomic.Pointer[slog.Logger]
	logIPBlocker  atomic.Pointer[ipblock.Blocker]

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
		l := logSink.Load()
		if l == nil {
			return
		}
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
