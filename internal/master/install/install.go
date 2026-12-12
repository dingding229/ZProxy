// Package install 负责渲染 Agent 安装脚本（GET /dl/install-agent.sh）。
//
// deploy/agent/zproxy-agent.service 与 deploy/agent/zproxy-agent.openrc 归 F2（T4）所有，
// 通过 zproxy/deploy 包 go:embed 直接嵌入主控二进制。
package install

import (
	"bytes"
	"crypto/x509"
	"embed"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"text/template"
	"unicode"

	"zproxy/deploy"
	"zproxy/internal/release"
)

//go:embed install-agent.sh.tmpl
var embeddedFS embed.FS

var scriptTmpl = template.Must(template.ParseFS(embeddedFS, "install-agent.sh.tmpl"))

type templateData struct {
	MasterURL            string
	SystemdUnit          string
	OpenRCScript         string
	ReleasePublicKeyPEMs []string
}

func encodeTrustedPublicKeyPEMs() []string {
	keys, err := release.TrustedKeys()
	if err != nil || len(keys) == 0 {
		return nil
	}
	out := make([]string, 0, len(keys))
	for _, pub := range keys {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			continue
		}
		block := pem.EncodeToMemory(&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: der,
		})
		out = append(out, strings.TrimSpace(string(block)))
	}
	return out
}

// ValidateMasterURL 对用于生成安装脚本的主控 URL 做防御性校验，
// 拒绝单引号、双引号、空白与控制字符，防止 shell 注入。
func ValidateMasterURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("master URL is empty")
	}
	for _, r := range raw {
		if r == '\'' || r == '"' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("master URL contains forbidden characters (quotes, whitespace, or control characters)")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("master URL must be a valid http or https URL with host")
	}
	return nil
}

// RenderAgentScript 生成 POSIX sh 兼容的 Agent 安装脚本（不含节点令牌）。
func RenderAgentScript(masterURL string) (string, error) {
	masterURL = strings.TrimRight(strings.TrimSpace(masterURL), "/")
	if err := ValidateMasterURL(masterURL); err != nil {
		return "", fmt.Errorf("install: invalid master URL: %w", err)
	}

	var buf bytes.Buffer
	err := scriptTmpl.Execute(&buf, templateData{
		MasterURL:            masterURL,
		SystemdUnit:          ensureTrailingNewline(deploy.AgentSystemdUnit),
		OpenRCScript:         ensureTrailingNewline(deploy.AgentOpenRCScript),
		ReleasePublicKeyPEMs: encodeTrustedPublicKeyPEMs(),
	})
	if err != nil {
		return "", fmt.Errorf("install: render script: %w", err)
	}
	return buf.String(), nil
}

func ensureTrailingNewline(s string) string {
	if s != "" && !strings.HasSuffix(s, "\n") {
		return s + "\n"
	}
	return s
}
