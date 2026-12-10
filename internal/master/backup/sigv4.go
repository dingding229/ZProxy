package backup

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	sigV4Algorithm  = "AWS4-HMAC-SHA256"
	sigV4EmptyHash  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	sigV4DateFormat = "20060102T150405Z"
	sigV4DayFormat  = "20060102"
)

// signAWSV4 使用标准库手写 AWS Signature Version 4 对 HTTP 请求签名（不引入 AWS SDK）。
// payloadHash 为请求体 SHA-256 小写十六进制（空体可传 "" 或 sigV4EmptyHash，或 "UNSIGNED-PAYLOAD"）。
func signAWSV4(req *http.Request, accessKey, secretKey, region, service, payloadHash string, now time.Time) {
	if payloadHash == "" {
		payloadHash = sigV4EmptyHash
	}
	nowUTC := now.UTC()
	amzDate := nowUTC.Format(sigV4DateFormat)
	dateStamp := nowUTC.Format(sigV4DayFormat)

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalURI := sigV4CanonicalURI(req.URL)
	canonicalQuery := sigV4CanonicalQuery(req.URL.Query())
	canonicalHeaders, signedHeaders := sigV4CanonicalHeaders(req, host)

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		scope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	signingKey := sigV4SigningKey(secretKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm, accessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func sigV4CanonicalURI(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	// 按 S3 SigV4 规范：对每一段解码后再按 RFC 3986 编码（保留 '/'）。
	// 若 RawPath 未设置，u.Path 已经是解码后的路径。
	raw := u.Path
	if raw == "" {
		return "/"
	}
	segs := strings.Split(raw, "/")
	for i, seg := range segs {
		segs[i] = sigV4EncodeSegment(seg)
	}
	out := strings.Join(segs, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out
}

// sigV4EncodeSegment 按 RFC 3986 编码单段路径/查询键名与值（unreserved: A-Z a-z 0-9 - _ . ~）。
func sigV4EncodeSegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	const upperHex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}

func sigV4CanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(q))
	for k, vals := range q {
		ek := sigV4EncodeSegment(k)
		if len(vals) == 0 {
			pairs = append(pairs, kv{ek, ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, kv{ek, sigV4EncodeSegment(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

func sigV4CanonicalHeaders(req *http.Request, host string) (canonical string, signed string) {
	headers := make(map[string][]string)
	headers["host"] = []string{strings.TrimSpace(host)}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		// 只签 host、x-amz-*、content-type、range（符合 S3 SigV4 最佳实践并匹配官方测试向量）
		if lk == "host" || lk == "authorization" {
			continue
		}
		if strings.HasPrefix(lk, "x-amz-") || lk == "content-type" || lk == "range" {
			cleaned := make([]string, len(vals))
			for i, v := range vals {
				cleaned[i] = collapseSpaces(strings.TrimSpace(v))
			}
			headers[lk] = append(headers[lk], cleaned...)
		}
	}

	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var cb strings.Builder
	for _, k := range keys {
		cb.WriteString(k)
		cb.WriteByte(':')
		cb.WriteString(strings.Join(headers[k], ","))
		cb.WriteByte('\n')
	}
	return cb.String(), strings.Join(keys, ";")
}

func collapseSpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
		} else {
			b.WriteByte(s[i])
			inSpace = false
		}
	}
	return b.String()
}

func sigV4SigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
