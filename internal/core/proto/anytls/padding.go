package anytls

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// DefaultPaddingSchemeLines 是 AnyTLS 协议文档（docs/protocol.md）定义的默认填充方案。
var DefaultPaddingSchemeLines = []string{
	"stop=8",
	"0=30-30",
	"1=100-400",
	"2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
	"3=9-9,500-1000",
	"4=500-1000",
	"5=500-1000",
	"6=500-1000",
	"7=500-1000",
}

// ValidatePaddingScheme 校验并规范化 padding_scheme，返回按 '\n' 拼接后的原始文本及其小写 hex MD5。
// 当 lines 为空时返回默认方案。
func ValidatePaddingScheme(lines []string) (raw string, md5Hex string, err error) {
	if len(lines) == 0 {
		raw = strings.Join(DefaultPaddingSchemeLines, "\n")
		sum := md5.Sum([]byte(raw))
		return raw, hex.EncodeToString(sum[:]), nil
	}

	cleaned := make([]string, 0, len(lines))
	stopVal := -1
	seenKeys := make(map[string]bool, len(lines))

	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return "", "", fmt.Errorf("padding_scheme line %d: expected key=value", i+1)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			return "", "", fmt.Errorf("padding_scheme line %d: empty key or value", i+1)
		}
		if seenKeys[k] {
			return "", "", fmt.Errorf("padding_scheme line %d: duplicate key %q", i+1, k)
		}
		seenKeys[k] = true

		if k == "stop" {
			n, convErr := strconv.Atoi(v)
			if convErr != nil || n < 0 || n > 100 {
				return "", "", fmt.Errorf("padding_scheme: invalid stop value %q (must be 0..100)", v)
			}
			stopVal = n
			cleaned = append(cleaned, fmt.Sprintf("stop=%d", n))
			continue
		}

		pktIdx, convErr := strconv.Atoi(k)
		if convErr != nil || pktIdx < 0 || pktIdx >= 100 {
			return "", "", fmt.Errorf("padding_scheme line %d: invalid packet key %q", i+1, k)
		}

		tokens := strings.Split(v, ",")
		if pktIdx == 0 && len(tokens) != 1 {
			return "", "", fmt.Errorf("padding_scheme: packet 0 does not support splitting")
		}
		normTokens := make([]string, 0, len(tokens))
		for _, tok := range tokens {
			tok = strings.TrimSpace(tok)
			if tok == "c" {
				if pktIdx == 0 {
					return "", "", fmt.Errorf("padding_scheme: packet 0 cannot use check mark 'c'")
				}
				normTokens = append(normTokens, "c")
				continue
			}
			loStr, hiStr, hasDash := strings.Cut(tok, "-")
			if !hasDash {
				return "", "", fmt.Errorf("padding_scheme key %q: invalid range token %q", k, tok)
			}
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo < 0 || hi < lo || hi > 65535 {
				return "", "", fmt.Errorf("padding_scheme key %q: invalid range %q", k, tok)
			}
			normTokens = append(normTokens, fmt.Sprintf("%d-%d", lo, hi))
		}
		cleaned = append(cleaned, fmt.Sprintf("%d=%s", pktIdx, strings.Join(normTokens, ",")))
	}

	if len(cleaned) == 0 {
		raw = strings.Join(DefaultPaddingSchemeLines, "\n")
		sum := md5.Sum([]byte(raw))
		return raw, hex.EncodeToString(sum[:]), nil
	}
	if stopVal < 0 {
		return "", "", fmt.Errorf("padding_scheme: missing required key 'stop'")
	}

	raw = strings.Join(cleaned, "\n")
	sum := md5.Sum([]byte(raw))
	return raw, hex.EncodeToString(sum[:]), nil
}
