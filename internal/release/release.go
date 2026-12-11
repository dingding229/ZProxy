// Package release 管理 Agent 发布清单（manifest.json）的 Ed25519 签名、验签与版本比较。
package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// PublicKeys 在构建时通过 -ldflags "-X zproxy/internal/release.PublicKeys=pub1,pub2" 注入。
// 逗号分隔的 base64 编码 32 字节 Ed25519 公钥列表，支持密钥轮换。
var PublicKeys string

type Manifest struct {
	Version          string                  `json:"version"`
	CreatedAt        int64                   `json:"created_at"`
	ProtocolVersion  int                     `json:"protocol_version,omitempty"`
	MinMasterVersion string                  `json:"min_master_version,omitempty"`
	Files            map[string]ManifestFile `json:"files"` // "linux-amd64", "linux-arm64"
}

type ManifestFile struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// GenerateKeypair 生成一对 base64 编码的 Ed25519 公钥与 32 字节私钥 seed。
func GenerateKeypair() (pubB64, privSeedB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv.Seed()), nil
}

// ParsePrivateKey 解析 base64 编码的 32 字节 Ed25519 seed（或 64 字节完整私钥）。
func ParsePrivateKey(raw string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("release: decode private key: %w", err)
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	default:
		return nil, fmt.Errorf("release: invalid private key length %d", len(b))
	}
}

// ParsePublicKeys 解析逗号或空白分隔的 base64 Ed25519 公钥列表。
func ParsePublicKeys(raw string) ([]ed25519.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	})
	keys := make([]ed25519.PublicKey, 0, len(parts))
	for _, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("release: invalid ed25519 public key")
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	return keys, nil
}

// TrustedKeys 返回编译期注入的受信任公钥列表；若未注入则返回 nil, nil。
func TrustedKeys() ([]ed25519.PublicKey, error) {
	return ParsePublicKeys(PublicKeys)
}

// AllowUnsignedDevBuild 仅在显式开发构建（version 为 "dev" 或编译带 -tags dev）时返回 true。
// 生产/正式版本未注入公钥时一律 fail-closed，拒绝无签名升级。
func AllowUnsignedDevBuild(version string) bool {
	if devBuildTag {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(version), "dev")
}

// SignManifest 使用 Ed25519 私钥对清单原文签名，返回 base64 签名串。
func SignManifest(priv ed25519.PrivateKey, manifestRaw []byte) string {
	sig := ed25519.Sign(priv, manifestRaw)
	return base64.StdEncoding.EncodeToString(sig)
}

// VerifyManifest 使用受信任公钥列表校验清单原文与 base64 签名（任意一把公钥通过即有效）。
func VerifyManifest(keys []ed25519.PublicKey, manifestRaw []byte, sigB64 string) error {
	if len(keys) == 0 {
		return errors.New("release: no trusted public keys configured")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("release: invalid signature encoding")
	}
	for _, k := range keys {
		if ed25519.Verify(k, manifestRaw, sig) {
			return nil
		}
	}
	return errors.New("release: signature verification failed")
}

// ParseManifest 解析并校验 manifest.json 的基本结构。
func ParseManifest(raw []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("release: parse manifest: %w", err)
	}
	m.Version = strings.TrimSpace(m.Version)
	if m.Version == "" || strings.ContainsAny(m.Version, "/\\ \t\r\n") {
		return Manifest{}, errors.New("release: invalid manifest version")
	}
	if len(m.Files) == 0 {
		return Manifest{}, errors.New("release: manifest has no files")
	}
	for arch, f := range m.Files {
		if f.URL == "" || f.Size <= 0 {
			return Manifest{}, fmt.Errorf("release: invalid file entry for %s", arch)
		}
		if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != sha256.Size {
			return Manifest{}, fmt.Errorf("release: invalid sha256 for %s", arch)
		}
	}
	return m, nil
}

// VerifyBinary 校验二进制字节流的体积与 SHA-256。
func VerifyBinary(data []byte, expected ManifestFile) error {
	if int64(len(data)) != expected.Size {
		return fmt.Errorf("release: binary size mismatch: got %d, want %d", len(data), expected.Size)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, expected.SHA256) {
		return fmt.Errorf("release: binary sha256 mismatch: got %s, want %s", got, expected.SHA256)
	}
	return nil
}

// CheckCompatibility 判定 Agent 清单是否与当前主控兼容：
// 1. manifest.ProtocolVersion > 0 时必须与主控 wire.ProtocolVersion 一致；
// 2. manifest.MinMasterVersion 非空且主控为正式 semver 时，主控版本不得低于要求；
// 3. 旧 manifest 缺失上述字段时视为兼容（向后兼容）。
func CheckCompatibility(m Manifest, masterProtocolVersion int, masterVersion string) (bool, string) {
	if m.ProtocolVersion > 0 && masterProtocolVersion > 0 && m.ProtocolVersion != masterProtocolVersion {
		return false, fmt.Sprintf("protocol version mismatch: agent=%d, master=%d", m.ProtocolVersion, masterProtocolVersion)
	}
	minMaster := strings.TrimSpace(m.MinMasterVersion)
	if minMaster != "" {
		cur := strings.TrimSpace(masterVersion)
		if idx := strings.IndexByte(cur, ' '); idx > 0 {
			cur = cur[:idx]
		}
		if _, ok := parseSemver(cur); ok {
			if IsNewer(minMaster, cur) {
				return false, fmt.Sprintf("requires master >= %s (current %s)", minMaster, cur)
			}
		}
	}
	return true, ""
}

// IsNewer 判断 target 版本是否高于 current 版本（支持 vX.Y.Z / X.Y.Z，无法解析为 semver 时做不等比较）。
func IsNewer(target, current string) bool {
	t := strings.TrimSpace(target)
	c := strings.TrimSpace(current)
	if t == "" || t == c {
		return false
	}
	// 去除 "-version" 附带的 "(commit)" 后缀
	if idx := strings.IndexByte(c, ' '); idx > 0 {
		c = c[:idx]
	}
	if t == c {
		return false
	}
	tv, tok := parseSemver(t)
	cv, cok := parseSemver(c)
	if tok && cok {
		for i := 0; i < 3; i++ {
			if tv.core[i] != cv.core[i] {
				return tv.core[i] > cv.core[i]
			}
		}
		return comparePrerelease(tv.pre, cv.pre) > 0
	}
	// 非标准开发版本（如 dev）视为可升级到正式版本
	return tok && !cok
}

type parsedSemver struct {
	core [3]int
	pre  string
}

func parseSemver(v string) (parsedSemver, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		pre = strings.TrimSpace(v[idx+1:])
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return parsedSemver{}, false
	}
	var out parsedSemver
	out.pre = pre
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return parsedSemver{}, false
		}
		out.core[i] = n
	}
	return out, true
}

// comparePrerelease 按 SemVer 2.0.0 规则比较预发布后缀：
// 无预发布后缀（正式版）严格大于有预发布后缀；两者均有后缀时逐段比较。
func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		ai, aNum := strconv.Atoi(pa[i])
		bi, bNum := strconv.Atoi(pb[i])
		switch {
		case aNum == nil && bNum == nil:
			if ai < bi {
				return -1
			}
			return 1
		case aNum == nil && bNum != nil:
			return -1
		case aNum != nil && bNum == nil:
			return 1
		default:
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}
