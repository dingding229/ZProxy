// Package bundled 将官方 snell-server v5/v6 二进制按目标架构嵌入 Agent 二进制（需构建标签 snell_bundled）。
package bundled

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const managedMarker = ".zproxy-managed"

// ErrNotBundled 表示当前构建未嵌入 snell-server 二进制（未启用 -tags snell_bundled 或非 linux/amd64|arm64）。
var ErrNotBundled = errors.New("snell bundled binaries not embedded in this build")

// Available 返回当前二进制是否内置了 snell-server v5 与 v6。
func Available() bool {
	return len(v5Bytes) > 0 && len(v6Bytes) > 0
}

// Extract 将内置的 snell-server v5/v6 原子释放到 baseDir/<sha256 前 12 位>/ 下，
// 返回释放后的 v5、v6 可执行文件路径，并清理同一 baseDir 下旧版本由本包释放的目录。
func Extract(baseDir string) (v5, v6 string, err error) {
	if !Available() {
		return "", "", ErrNotBundled
	}
	return extractBytes(baseDir, v5Bytes, v6Bytes)
}

func bundleHashPrefix(b5, b6 []byte) string {
	h := sha256.New()
	_, _ = h.Write(b5)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(b6)
	return hex.EncodeToString(h.Sum(nil))[:12]
}

func extractBytes(baseDir string, b5, b6 []byte) (string, string, error) {
	if baseDir == "" {
		return "", "", errors.New("snell bundled: baseDir is empty")
	}
	if len(b5) == 0 || len(b6) == 0 {
		return "", "", ErrNotBundled
	}

	prefix := bundleHashPrefix(b5, b6)
	targetDir := filepath.Join(baseDir, prefix)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return "", "", fmt.Errorf("snell bundled: mkdir %s: %w", targetDir, err)
	}

	// 写入受管标记，确保清理旧目录时只删除本 Agent 释放的目录。
	markerPath := filepath.Join(targetDir, managedMarker)
	if _, err := os.Stat(markerPath); err != nil {
		if err := os.WriteFile(markerPath, []byte(prefix+"\n"), 0o644); err != nil {
			return "", "", fmt.Errorf("snell bundled: write marker %s: %w", markerPath, err)
		}
	}

	v5Path := filepath.Join(targetDir, "snell-server-v5")
	if err := extractOne(v5Path, b5); err != nil {
		return "", "", fmt.Errorf("snell bundled: extract v5: %w", err)
	}

	v6Path := filepath.Join(targetDir, "snell-server-v6")
	if err := extractOne(v6Path, b6); err != nil {
		return "", "", fmt.Errorf("snell bundled: extract v6: %w", err)
	}

	// 清理同一 baseDir 下非当前 hash 的旧受管目录（清理失败不影响本次运行）。
	cleanupStaleDirs(baseDir, prefix)

	return v5Path, v6Path, nil
}

func extractOne(dst string, content []byte) error {
	wantSum := sha256.Sum256(content)

	if ok, err := fileMatches(dst, wantSum); err == nil && ok {
		return nil
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".snell-extract-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp: %w", err)
	}

	gotSum, err := fileSHA256(tmpName)
	if err != nil {
		return fmt.Errorf("verify temp sha256: %w", err)
	}
	if gotSum != wantSum {
		return fmt.Errorf("sha256 mismatch after write: got %x want %x", gotSum, wantSum)
	}

	if err := os.Chmod(tmpName, 0o755); err != nil {
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpName, dst, err)
	}
	cleanupTmp = false
	return nil
}

func fileMatches(path string, want [32]byte) (bool, error) {
	st, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return false, nil
	}
	got, err := fileSHA256(path)
	if err != nil {
		return false, err
	}
	return got == want, nil
}

func fileSHA256(path string) ([32]byte, error) {
	var zero [32]byte
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return zero, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func cleanupStaleDirs(baseDir, keepName string) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == keepName {
			continue
		}
		dir := filepath.Join(baseDir, entry.Name())
		if _, err := os.Stat(filepath.Join(dir, managedMarker)); err != nil {
			// 非本 Agent 释放的目录，不碰。
			continue
		}
		_ = os.RemoveAll(dir)
	}
}
