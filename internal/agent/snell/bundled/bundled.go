// Package bundled 将官方 snell-server v5/v6 二进制按目标架构嵌入 Agent 二进制（需构建标签 snell_bundled）。
package bundled

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const managedMarker = ".zproxy-managed"

// ErrNotBundled 表示当前构建未嵌入 snell-server 二进制（未启用 -tags snell_bundled 或非 linux/amd64|arm64）。
var ErrNotBundled = errors.New("snell bundled binaries not embedded in this build")

// Available 返回当前二进制是否内置了 snell-server v5 与 v6。
func Available() bool {
	return len(v5Bytes) > 0 && len(v6Bytes) > 0
}

// GlibcAvailable 返回当前二进制是否内置了供 OpenWrt/musl 使用的最小 glibc 运行时。
func GlibcAvailable() bool {
	return len(glibcTarGz) > 0 && glibcLoaderName != ""
}

// ExtractGlibc 将内置的最小 glibc 运行时原子释放到 baseDir/<sha256 前 12 位>/ 下，
// 返回动态链接器路径（ld-linux-*.so.*）与库目录路径，并清理同一 baseDir 下旧版本受管目录。
func ExtractGlibc(baseDir string) (loaderPath, libDir string, err error) {
	if !GlibcAvailable() {
		return "", "", ErrNotBundled
	}
	return extractGlibcArchive(baseDir, glibcTarGz, glibcLoaderName)
}

func extractGlibcArchive(baseDir string, archive []byte, loaderName string) (string, string, error) {
	if baseDir == "" {
		return "", "", errors.New("snell bundled: glibc baseDir is empty")
	}
	if len(archive) == 0 || loaderName == "" {
		return "", "", ErrNotBundled
	}
	sum := sha256.Sum256(archive)
	prefix := hex.EncodeToString(sum[:])[:12]
	targetDir := filepath.Join(baseDir, prefix)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return "", "", fmt.Errorf("snell bundled: mkdir glibc %s: %w", targetDir, err)
	}
	_ = os.Chmod(targetDir, 0o755)

	markerPath := filepath.Join(targetDir, managedMarker)
	if _, err := os.Stat(markerPath); err != nil {
		if err := os.WriteFile(markerPath, []byte(prefix+"\n"), 0o644); err != nil {
			return "", "", fmt.Errorf("snell bundled: write glibc marker %s: %w", markerPath, err)
		}
	}

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return "", "", fmt.Errorf("snell bundled: gzip open glibc: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("snell bundled: read glibc tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := filepath.Base(strings.TrimSpace(hdr.Name))
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			return "", "", fmt.Errorf("snell bundled: invalid glibc entry name %q", hdr.Name)
		}
		content, err := io.ReadAll(io.LimitReader(tr, 16<<20))
		if err != nil {
			return "", "", fmt.Errorf("snell bundled: read glibc entry %s: %w", name, err)
		}
		dst := filepath.Join(targetDir, name)
		if err := extractOne(dst, content); err != nil {
			return "", "", fmt.Errorf("snell bundled: extract glibc %s: %w", name, err)
		}
	}

	loaderPath := filepath.Join(targetDir, loaderName)
	st, err := os.Stat(loaderPath)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return "", "", fmt.Errorf("snell bundled: glibc loader %s missing after extract", loaderPath)
	}
	cleanupStaleDirs(baseDir, prefix)
	return loaderPath, targetDir, nil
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
