package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func deriveSubKey(masterKey []byte, purpose string) []byte {
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte(purpose))
	return mac.Sum(nil)
}

func secretKeyFingerprint(masterKey []byte) string {
	sum := DeriveSubKey(masterKey, keyFingerprintPurpose)
	return hex.EncodeToString(sum[:16])
}

func loadOrCreateSecretKey(dataDir string) ([]byte, bool, error) {
	if dataDir == "" {
		return nil, false, errors.New("auth: data_dir is empty")
	}
	path := filepath.Join(dataDir, secretKeyFileName)
	raw, err := os.ReadFile(path)
	if err == nil {
		key, perr := parseSecretKeyBytes(raw)
		if perr != nil {
			return nil, false, fmt.Errorf("auth: parse %s: %w", path, perr)
		}
		return key, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("auth: read %s: %w", path, err)
	}

	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, false, fmt.Errorf("auth: mkdir %s: %w", dataDir, err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, false, fmt.Errorf("auth: rand secret key: %w", err)
	}
	encoded := hex.EncodeToString(key) + "\n"

	// 使用 O_CREATE|O_EXCL 避免并发首次启动时互相覆盖。
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, false, fmt.Errorf("auth: read existing %s: %w", path, rerr)
			}
			k, perr := parseSecretKeyBytes(raw)
			return k, false, perr
		}
		return nil, false, fmt.Errorf("auth: create %s: %w", path, err)
	}
	if _, err := f.WriteString(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, false, fmt.Errorf("auth: write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, false, fmt.Errorf("auth: close %s: %w", path, err)
	}
	return key, true, nil
}

func parseSecretKeyBytes(raw []byte) ([]byte, error) {
	if len(raw) == 32 {
		out := make([]byte, 32)
		copy(out, raw)
		return out, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	b, err := hex.DecodeString(trimmed)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid secret.key format (expected 32 raw bytes or 64 hex chars)")
	}
	return b, nil
}

func encryptSecret(key, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("auth: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("auth: aes gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("auth: gcm nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSecret(key []byte, encoded string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("auth: decode secret ciphertext: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("auth: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("auth: aes gcm: %w", err)
	}
	if len(data) < gcm.NonceSize() {
		return nil, errors.New("auth: secret ciphertext too short")
	}
	nonce, ct := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("auth: decrypt secret: %w", err)
	}
	return plain, nil
}
