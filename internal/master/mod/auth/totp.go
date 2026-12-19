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

var (
	base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)
)

func generateTOTPSecret() ([]byte, error) {
	b := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("auth: rand totp secret: %w", err)
	}
	return b, nil
}

func encodeTOTPSecret(secret []byte) string {
	return base32NoPad.EncodeToString(secret)
}

func decodeTOTPSecret(s string) ([]byte, error) {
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

func buildOTPAuthURI(issuer, account, secretBase32 string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secretBase32)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", TOTPDigits))
	q.Set("period", fmt.Sprintf("%d", TOTPPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func generateHOTPWithHash(hashFn func() hash.Hash, secret []byte, counter uint64, digits int) string {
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

func generateTOTP(secret []byte, t time.Time) string {
	step := uint64(t.Unix() / TOTPPeriod)
	return GenerateHOTPWithHash(sha1.New, secret, step, TOTPDigits)
}

func verifyTOTP(secret []byte, code string, now time.Time, skew int) (int64, bool) {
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

func generateRecoveryCodesWithKey(hmacKey []byte, count int) (plain []string, hashes []string, err error) {
	if len(hmacKey) == 0 {
		return nil, nil, fmt.Errorf("auth: recovery code hmac key is required")
	}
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
		hashes = append(hashes, HashRecoveryCodeHMAC(hmacKey, formatted))
	}
	return plain, hashes, nil
}

func normalizeRecoveryCode(code string) (string, bool) {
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

func hashRecoveryCodeHMAC(key []byte, code string) string {
	norm, ok := NormalizeRecoveryCode(code)
	if !ok || len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("recovery:" + norm))
	return "v2:" + hex.EncodeToString(mac.Sum(nil))
}
