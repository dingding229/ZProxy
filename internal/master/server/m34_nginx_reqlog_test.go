package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestM34_NginxAndGoReqlogRedactSharedSecretSamples 验证 M34：
// 1. Go 层 RedactPath 对含订阅令牌、token=、key=、secret= 等样本 URL 脱敏；
// 2. 内外 Nginx 配置均只记录规范化路径 $uri（不写 $request_uri 查询串）且不记录原始 $http_referer。
func TestM34_NginxAndGoReqlogRedactSharedSecretSamples(t *testing.T) {
	samples := []struct {
		raw     string
		secrets []string
	}{
		{
			raw:     "/sub/m34-sub-secret-03?token=m34-tok-04&key=m34-key-05&format=clash",
			secrets: []string{"m34-sub-secret-03", "m34-tok-04", "m34-key-05"},
		},
		{
			raw:     "/zp/sub//m34-subpath-14?access_token=m34-subtok-15&api_key=m34-subkey-16",
			secrets: []string{"m34-subpath-14", "m34-subtok-15", "m34-subkey-16"},
		},
		{
			raw:     "/s/m34-short-secret-17?password=m34-pass-18&secret=m34-sec-19&sig=m34-sig-20",
			secrets: []string{"m34-short-secret-17", "m34-pass-18", "m34-sec-19", "m34-sig-20"},
		},
		{
			raw:     "/api/nodes/1/logs?token=m34-tok-21&key=m34-key-22",
			secrets: []string{"m34-tok-21", "m34-key-22"},
		},
	}

	// 1. Go 层 RedactPath 验收
	for _, tc := range samples {
		got := RedactPath(tc.raw)
		for _, sec := range tc.secrets {
			if strings.Contains(got, sec) {
				t.Errorf("RedactPath(%q) = %q leaked secret %q", tc.raw, got, sec)
			}
		}
	}

	// 2. 内外 Nginx 访问日志配置验收（在旧配置上会因 $request_uri 与原始 $http_referer 失败）
	repoRoot := filepath.Join("..", "..", "..")
	nginxFiles := []string{
		filepath.Join(repoRoot, "deploy", "docker", "nginx.conf.template"),
		filepath.Join(repoRoot, "scripts", "proxy", "nginx.conf"),
	}

	logFmtRe := regexp.MustCompile(`(?s)log_format\s+\S+\s+(.*?);`)
	mapUriRe := regexp.MustCompile(`map\s+\$uri\s+\$\w+`)
	mapReqUriRe := regexp.MustCompile(`map\s+\$request_uri\s+\$\w+`)
	mapRefRe := regexp.MustCompile(`map\s+\$http_referer\s+\$\w+`)

	for _, p := range nginxFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		text := string(data)

		if mapReqUriRe.MatchString(text) {
			t.Errorf("%s: must map $uri instead of $request_uri so raw query strings are never logged", p)
		}
		if !mapUriRe.MatchString(text) {
			t.Errorf("%s: expected map $uri redaction rule", p)
		}
		if !mapRefRe.MatchString(text) {
			t.Errorf("%s: expected map $http_referer redaction rule", p)
		}

		m := logFmtRe.FindStringSubmatch(text)
		if len(m) < 2 {
			t.Fatalf("%s: log_format directive not found", p)
		}
		logFmtBody := m[1]
		if strings.Contains(logFmtBody, "$request_uri") || strings.Contains(logFmtBody, "$args") || strings.Contains(logFmtBody, "$query_string") {
			t.Errorf("%s: log_format must not include raw query variables: %s", p, logFmtBody)
		}
		if strings.Contains(logFmtBody, "$http_referer") {
			t.Errorf("%s: log_format must not include raw $http_referer: %s", p, logFmtBody)
		}
	}
}

// TestCross1_X03_X08_NginxMapRulesNoGreedyBypassAndStripUserinfo 验证 X03 与 X08：
// 1. 内外 Nginx 的 map $uri 不得使用贪婪 (?<pre>.*/)（会泄露 /sub/<token>/sub/x 中的真实令牌）；
// 2. 内置 Nginx 精确锚定 ${BASE_PREFIX} 下的 /sub/ 与 /s/，外层 Nginx 排除 api/assets/docs 等正常前缀；
// 3. map $http_referer 必须剥离 userinfo@，防止 https://user:pass@host/... 凭据泄露进日志。
func TestCross1_X03_X08_NginxMapRulesNoGreedyBypassAndStripUserinfo(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	nginxFiles := []string{
		filepath.Join(repoRoot, "deploy", "docker", "nginx.conf.template"),
		filepath.Join(repoRoot, "scripts", "proxy", "nginx.conf"),
	}

	// 验证 Referer 规则（RE2 兼容，可直接用 Go regexp 验证样本）
	refRe := regexp.MustCompile(`(?i)^(?P<ref_scheme>https?://)(?:[^/?#@]+@)?(?P<ref_host>[^/?#]+)`)
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"https://admin:topsecret@panel.example.com/sub/tok?k=1", "https://panel.example.com"},
		{"http://user@example.com:8080/s/abc", "http://example.com:8080"},
		{"https://panel.example.com/sub/tok", "https://panel.example.com"},
	} {
		m := refRe.FindStringSubmatchIndex(tc.in)
		if m == nil {
			t.Fatalf("referer regex did not match %q", tc.in)
		}
		got := string(refRe.ExpandString(nil, "${ref_scheme}${ref_host}", tc.in, m))
		if got != tc.want {
			t.Fatalf("referer redaction(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 验证内置 /sub/ 规则对贪婪嵌套、重复斜杠、大小写及正常路径的行为
	subRe := regexp.MustCompile(`(?i)^/+(?P<seg>sub)/+.+$`)
	for _, tc := range []struct {
		in         string
		shouldMask bool
	}{
		{"/sub/SECRET_TOK/sub/extra", true},
		{"/sub/SECRET_TOK/s/1", true},
		{"/sub///SECRET_TOK/tail", true},
		{"/SUB/SECRET_UPPER", true},
		{"/assets/sub/app.js", false},
		{"/docs/sub/guide", false},
		{"/api/v1/sub/status", false},
	} {
		matched := subRe.MatchString(tc.in)
		if matched != tc.shouldMask {
			t.Errorf("sub rule match(%q) = %v, want %v", tc.in, matched, tc.shouldMask)
		}
	}

	for _, p := range nginxFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		text := string(data)

		// 旧配置的贪婪前缀必须彻底移除
		if strings.Contains(text, `(?<pre>.*/)?(?<seg>sub|s)`) {
			t.Errorf("%s: still contains greedy (?<pre>.*/) subscription redaction regex (X03)", p)
		}
		// 必须使用大小写不敏感且全收口令牌及后续路径的规则
		if !strings.Contains(text, `(?<seg>sub)/+.+$`) {
			t.Errorf("%s: expected anchored full-tail redaction rule for /sub/ (X03)", p)
		}
		// 必须排除 /s/api 与 /s/assets 避免误脱敏
		if !strings.Contains(text, `(?!(?:api|assets)(?:/|$))`) {
			t.Errorf("%s: expected /s/ rule to exclude api/assets paths (X03)", p)
		}
		// Referer 规则必须剥离 userinfo@ 且不得使用与 Nginx 内置变量冲突的 scheme/host 捕获组名
		if !strings.Contains(text, `(?:[^/?#@]+@)?(?<ref_host>[^/?#]+)`) {
			t.Errorf("%s: map $http_referer must strip userinfo@ using ref_host (X08)", p)
		}
	}
}
