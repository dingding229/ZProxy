package logx

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

var (
	reNormIPv4Port = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b`)
	reNormIPv6     = regexp.MustCompile(`(?i)\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\]?(?::\d+)?`)
	reNormHex      = regexp.MustCompile(`\b(?:0x)?[0-9a-fA-F]{8,}\b`)
	reNormNum      = regexp.MustCompile(`\b\d+\b`)
	reNormSpaces   = regexp.MustCompile(`\s+`)
)

// NormalizeMessage 将消息中的地址、哈希与数字归一化，用于生成稳定的问题指纹。
func NormalizeMessage(msg string) string {
	s := strings.TrimSpace(msg)
	if s == "" {
		return ""
	}
	s = reUUID.ReplaceAllString(s, "<uuid>")
	s = reNormIPv4Port.ReplaceAllString(s, "<ip>")
	s = reNormIPv6.ReplaceAllStringFunc(s, func(m string) string {
		// 仅替换包含至少两个冒号的 IPv6 形态，避免误伤时间或前缀
		if strings.Count(m, ":") >= 2 {
			return "<ip>"
		}
		return m
	})
	s = reNormHex.ReplaceAllString(s, "<hex>")
	s = reNormNum.ReplaceAllString(s, "<n>")
	s = reNormSpaces.ReplaceAllString(s, " ")
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}

// Fingerprint 计算问题指纹（来源 + 节点 + 组件 + 归一化消息）。
func Fingerprint(source string, nodeID int64, component, message string) string {
	norm := NormalizeMessage(message)
	raw := strings.ToLower(strings.TrimSpace(source)) + "|" +
		strconv.FormatInt(nodeID, 10) + "|" +
		strings.ToLower(strings.TrimSpace(component)) + "|" +
		norm
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

// TruncateUTF8 将字符串安全截断到不超过 maxBytes 字节。
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	// 回退到合法 UTF-8 边界
	i := maxBytes
	for i > 0 && (s[i]&0xC0) == 0x80 {
		i--
	}
	return s[:i]
}
