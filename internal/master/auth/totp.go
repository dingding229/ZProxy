package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math"
	"math/big"
	"net/url"
	"strings"
	"time"
)

const (
	TOTPIssuer          = "ZProxy"
	TOTPSecretBytes     = 20
	TOTPPeriod          = 30
	TOTPDigits          = 6
	TOTPSkew            = 1
	RecoveryCodeCount   = 10
	recoveryCodeHalfLen = 4
	// 去除易混淆字符 0/O/1/I/L，便于用户抄写和输入。
	recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
)

var (
	base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// GenerateTOTPSecret 生成 20 字节随机 TOTP 密钥。
func GenerateTOTPSecret() ([]byte, error) {
	b := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("auth: rand totp secret: %w", err)
	}
	return b, nil
}

// EncodeTOTPSecret 将原始密钥编码为无填充大写 Base32。
func EncodeTOTPSecret(secret []byte) string {
	return base32NoPad.EncodeToString(secret)
}

// DecodeTOTPSecret 解码 Base32 密钥（容忍空白、小写与等号填充）。
func DecodeTOTPSecret(s string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(s), " ", ""), "="))
	if cleaned == "" {
		return nil, errors.New("auth: empty totp secret")
	}
	b, err := base32NoPad.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("auth: decode totp secret: %w", err)
	}
	return b, nil
}

// BuildOTPAuthURI 生成标准 otpauth://totp/ URI（SHA1, 6 digits, 30s）。
func BuildOTPAuthURI(issuer, account, secretBase32 string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secretBase32)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", TOTPDigits))
	q.Set("period", fmt.Sprintf("%d", TOTPPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// GenerateHOTPWithHash 按 RFC 4226 使用指定哈希函数计算 HOTP 验证码。
func GenerateHOTPWithHash(hashFn func() hash.Hash, secret []byte, counter uint64, digits int) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)

	mac := hmac.New(hashFn, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(math.Pow10(digits))
	return fmt.Sprintf("%0*d", digits, code%mod)
}

// GenerateTOTP 按 RFC 6238（SHA1、6 位、30 秒步长）生成指定时刻的验证码。
func GenerateTOTP(secret []byte, t time.Time) string {
	step := uint64(t.Unix() / TOTPPeriod)
	return GenerateHOTPWithHash(sha1.New, secret, step, TOTPDigits)
}

// VerifyTOTP 校验 6 位 TOTP 验证码，允许前后各 skew 个步长。
// 命中时返回对应的步长和 true。
func VerifyTOTP(secret []byte, code string, now time.Time, skew int) (int64, bool) {
	code = strings.TrimSpace(code)
	if !isSixDigits(code) {
		return 0, false
	}
	if skew < 0 {
		skew = 0
	}
	curStep := now.Unix() / TOTPPeriod
	for delta := -skew; delta <= skew; delta++ {
		step := curStep + int64(delta)
		if step < 0 {
			continue
		}
		expected := GenerateHOTPWithHash(sha1.New, secret, uint64(step), TOTPDigits)
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func isSixDigits(s string) bool {
	if len(s) != TOTPDigits {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// GenerateRecoveryCodes 生成 count 个格式为 xxxx-xxxx 的一次性恢复码及其哈希（兼容旧调用）。
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	return GenerateRecoveryCodesWithKey(nil, count)
}

// GenerateRecoveryCodesWithKey 生成 count 个一次性恢复码；若提供 HMAC 密钥则使用 v2 HMAC-SHA256 格式。
func GenerateRecoveryCodesWithKey(hmacKey []byte, count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	max := big.NewInt(int64(len(recoveryAlphabet)))

	for len(plain) < count {
		var raw [recoveryCodeHalfLen * 2]byte
		for i := range raw {
			n, err := rand.Int(rand.Reader, max)
			if err != nil {
				return nil, nil, fmt.Errorf("auth: rand recovery code: %w", err)
			}
			raw[i] = recoveryAlphabet[n.Int64()]
		}
		norm := string(raw[:])
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		formatted := norm[:recoveryCodeHalfLen] + "-" + norm[recoveryCodeHalfLen:]
		plain = append(plain, formatted)
		if len(hmacKey) > 0 {
			hashes = append(hashes, HashRecoveryCodeHMAC(hmacKey, formatted))
		} else {
			hashes = append(hashes, HashRecoveryCode(formatted))
		}
	}
	return plain, hashes, nil
}

// NormalizeRecoveryCode 规范化恢复码输入（去空白、去连字符、转小写）。
func NormalizeRecoveryCode(code string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	if len(s) != recoveryCodeHalfLen*2 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return "", false
		}
	}
	return s, true
}

// HashRecoveryCode 返回规范化恢复码的旧版 SHA-256 哈希（用于兼容升级前已生成的恢复码）。
func HashRecoveryCode(code string) string {
	norm, ok := NormalizeRecoveryCode(code)
	if !ok {
		return ""
	}
	return HashToken("recovery:" + norm)
}

// HashRecoveryCodeHMAC 返回规范化恢复码的带密钥 HMAC-SHA256 哈希（v2 格式，防止数据库单独泄露后离线穷举）。
func HashRecoveryCodeHMAC(key []byte, code string) string {
	norm, ok := NormalizeRecoveryCode(code)
	if !ok || len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("recovery:" + norm))
	return "v2:" + hex.EncodeToString(mac.Sum(nil))
}
