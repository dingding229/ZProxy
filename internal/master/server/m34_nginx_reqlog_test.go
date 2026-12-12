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
