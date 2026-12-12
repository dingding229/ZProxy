package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"zproxy/internal/master/safehttp"
)

const (
	DefaultTelegramAPIBase = "https://api.telegram.org"
	SignatureHeader        = "X-ZProxy-Signature"
)

// TelegramConfig 保存 Telegram Bot 渠道的非敏感配置（bot_token 单独加密存储）。
type TelegramConfig struct {
	ChatID     string `json:"chat_id"`
	APIBaseURL string `json:"api_base_url,omitempty"`
}

// WebhookConfig 保存通用 Webhook 渠道的非敏感配置（secret 单独加密存储）。
type WebhookConfig struct {
	URL string `json:"url"`
}

// WebhookPayload 是发送给 Webhook 的标准 JSON 负载。
type WebhookPayload struct {
	Event      string            `json:"event"`
	Severity   Severity          `json:"severity"`
	IsRecovery bool              `json:"is_recovery"`
	Subject    Subject           `json:"subject"`
	Message    string            `json:"message"`
	Fields     map[string]string `json:"fields,omitempty"`
	Timestamp  int64             `json:"timestamp"`
}

// SignWebhookPayload 计算 Webhook HMAC-SHA256 签名头值（sha256=<hex>）。
func SignWebhookPayload(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// MaskSecret 对敏感凭据做脱敏展示，日志与 API 均不得暴露明文。
func MaskSecret(hasSecret bool) string {
	if !hasSecret {
		return ""
	}
	return "***"
}

var (
	urlInErrorRe = regexp.MustCompile(`https?://[^\s"'<>]+`)
)

func isBlockedAlertIP(a netip.Addr) bool {
	return safehttp.IsBlockedIP(a, true, false)
}

// newSafeAlertHTTPClient 创建带 SSRF 防护与禁止重定向的告警专用 HTTP 客户端（SEC-09：Proxy=nil，拒回环/链路本地/云元数据/IPv6 过渡前缀）。
func newSafeAlertHTTPClient(timeout time.Duration) *http.Client {
	return safehttp.NewClient(safehttp.Options{
		Timeout:        timeout,
		MaxRedirects:   -1,
		AllowPrivateIP: true,
		AllowLoopback:  false,
		Proxy:          nil,
	})
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("URL must start with http:// or https:// and include a host")
	}
	return nil
}

func redactURLsInText(s string) string {
	return urlInErrorRe.ReplaceAllStringFunc(s, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		changed := false
		if u.User != nil {
			u.User = nil
			changed = true
		}
		if u.RawQuery != "" {
			u.RawQuery = "redacted"
			changed = true
		}
		if !changed {
			return raw
		}
		return u.String()
	})
}

func sanitizeError(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	msg := redactURLsInText(err.Error())
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "***")
		}
	}
	runes := []rune(msg)
	if len(runes) > 512 {
		msg = string(runes[:512]) + "..."
	}
	return msg
}

func formatTelegramHTML(ev Event, ts int64) string {
	var b strings.Builder
	badge := "INFO"
	switch ev.Severity {
	case SeverityCritical:
		badge = "CRITICAL"
	case SeverityWarning:
		badge = "WARNING"
	}
	if ev.IsRecovery {
		badge = "RECOVERED"
	}
	title := ev.Type
	if spec, ok := LookupEventSpec(ev.Type); ok {
		title = spec.Label
	} else if ev.Type == "test" {
		title = "测试通知"
	}
	fmt.Fprintf(&b, "<b>[%s] ZProxy %s</b>\n", html.EscapeString(badge), html.EscapeString(title))
	if ev.Subject.Name != "" || ev.Subject.ID != "" {
		subj := ev.Subject.Name
		if subj == "" {
			subj = ev.Subject.ID
		}
		if ev.Subject.Kind != "" {
			fmt.Fprintf(&b, "对象: <code>%s</code> (%s)\n", html.EscapeString(subj), html.EscapeString(ev.Subject.Kind))
		} else {
			fmt.Fprintf(&b, "对象: <code>%s</code>\n", html.EscapeString(subj))
		}
	}
	if ev.Message != "" {
		fmt.Fprintf(&b, "%s\n", html.EscapeString(ev.Message))
	}
	if len(ev.Fields) > 0 {
		keys := make([]string, 0, len(ev.Fields))
		for k := range ev.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "• %s: <code>%s</code>\n", html.EscapeString(k), html.EscapeString(ev.Fields[k]))
		}
	}
	fmt.Fprintf(&b, "时间: %s", time.Unix(ts, 0).UTC().Format(time.RFC3339))
	return b.String()
}

func redactWebhookURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "***"
	}
	if u.Path != "" && u.Path != "/" {
		return u.Scheme + "://" + u.Host + "/***"
	}
	return u.Scheme + "://" + u.Host
}

func (s *Service) sendWebhook(ctx context.Context, cfg WebhookConfig, secret string, payloadBytes []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(payloadBytes))
	if err != nil {
		return fmt.Errorf("build webhook request: %s", sanitizeError(err, cfg.URL))
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "ZProxy-Alerts/1.0")
	if secret != "" {
		req.Header.Set(SignatureHeader, SignWebhookPayload(secret, payloadBytes))
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		msg := strings.ReplaceAll(err.Error(), cfg.URL, redactWebhookURL(cfg.URL))
		return fmt.Errorf("webhook request failed: %s", sanitizeError(errors.New(msg), secret))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (s *Service) resolveTelegramBaseURL(cfg TelegramConfig) string {
	if u := strings.TrimSpace(cfg.APIBaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	if s.telegramBaseURL != "" {
		return strings.TrimRight(s.telegramBaseURL, "/")
	}
	if env := strings.TrimSpace(os.Getenv("ZPROXY_TELEGRAM_API_BASE")); env != "" {
		return strings.TrimRight(env, "/")
	}
	return DefaultTelegramAPIBase
}

func (s *Service) sendTelegram(ctx context.Context, cfg TelegramConfig, botToken string, ev Event, ts int64, sentChats map[string]bool) error {
	if botToken == "" {
		return errors.New("telegram bot_token is empty")
	}
	baseURL := s.resolveTelegramBaseURL(cfg)
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", baseURL, botToken)
	text := formatTelegramHTML(ev, ts)

	chatIDs := parseChatIDs(cfg.ChatID)
	if len(chatIDs) == 0 {
		return errors.New("telegram chat_id is empty")
	}

	var firstErr error
	for _, cid := range chatIDs {
		if sentChats != nil && sentChats[cid] {
			continue
		}
		reqBody, _ := json.Marshal(map[string]any{
			"chat_id":    cid,
			"text":       text,
			"parse_mode": "HTML",
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
		if err != nil {
			firstErr = fmt.Errorf("build telegram request: %s", sanitizeError(err, botToken))
			continue
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		resp, err := s.httpClient.Do(req)
		if err != nil {
			firstErr = fmt.Errorf("telegram request failed: %s", sanitizeError(err, botToken))
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			firstErr = fmt.Errorf("telegram returned HTTP %d: %s", resp.StatusCode, sanitizeError(errors.New(strings.TrimSpace(string(body))), botToken))
			continue
		}
		if sentChats != nil {
			sentChats[cid] = true
		}
	}
	return firstErr
}

func parseChatIDs(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == ' '
	})
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
