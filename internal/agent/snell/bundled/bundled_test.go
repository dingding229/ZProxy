package bundled

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExtractBytesLifecycle(t *testing.T) {
	baseDir := t.TempDir()
	b5 := []byte("#!/bin/sh\necho snell-v5\n")
	b6 := []byte("#!/bin/sh\necho snell-v6\n")

	// 1. 首次释放：文件存在、可执行、sha256 一致。
	v5, v6, err := extractBytes(baseDir, b5, b6)
	if err != nil {
		t.Fatalf("first extract failed: %v", err)
	}
	assertFileMatches(t, v5, b5)
	assertFileMatches(t, v6, b6)

	// 2. 重复释放：校验一致时跳过重写（mtime 保持不变）。
	oldTime := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	if err := os.Chtimes(v5, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes v5: %v", err)
	}
	if err := os.Chtimes(v6, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes v6: %v", err)
	}

	v5Again, v6Again, err := extractBytes(baseDir, b5, b6)
	if err != nil {
		t.Fatalf("second extract failed: %v", err)
	}
	if v5Again != v5 || v6Again != v6 {
		t.Fatalf("paths changed: got (%s,%s) want (%s,%s)", v5Again, v6Again, v5, v6)
	}
	st5, err := os.Stat(v5)
	if err != nil {
		t.Fatalf("stat v5: %v", err)
	}
	if !st5.ModTime().Equal(oldTime) {
		t.Fatalf("expected v5 skip rewrite (mtime unchanged), got %v want %v", st5.ModTime(), oldTime)
	}

	// 3. 文件损坏：sha256 不一致时应自动重新释放恢复。
	if err := os.WriteFile(v5, []byte("corrupted-binary"), 0o755); err != nil {
		t.Fatalf("corrupt v5: %v", err)
	}
	if _, _, err := extractBytes(baseDir, b5, b6); err != nil {
		t.Fatalf("re-extract after corruption failed: %v", err)
	}
	assertFileMatches(t, v5, b5)

	// 4. 清理旧受管目录，同时保留非受管目录。
	staleManaged := filepath.Join(baseDir, "000000000000")
	if err := os.MkdirAll(staleManaged, 0o755); err != nil {
		t.Fatalf("mkdir stale managed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleManaged, managedMarker), []byte("old\n"), 0o644); err != nil {
		t.Fatalf("write stale marker: %v", err)
	}
	unmanaged := filepath.Join(baseDir, "custom-keep")
	if err := os.MkdirAll(unmanaged, 0o755); err != nil {
		t.Fatalf("mkdir unmanaged: %v", err)
	}

	b5New := []byte("#!/bin/sh\necho snell-v5-new\n")
	v5New, v6New, err := extractBytes(baseDir, b5New, b6)
	if err != nil {
		t.Fatalf("upgrade extract failed: %v", err)
	}
	assertFileMatches(t, v5New, b5New)
	assertFileMatches(t, v6New, b6)

	if _, err := os.Stat(staleManaged); !os.IsNotExist(err) {
		t.Fatalf("expected stale managed dir %s removed, err=%v", staleManaged, err)
	}
	if _, err := os.Stat(filepath.Dir(v5)); !os.IsNotExist(err) {
		t.Fatalf("expected previous version dir %s removed, err=%v", filepath.Dir(v5), err)
	}
	if _, err := os.Stat(unmanaged); err != nil {
		t.Fatalf("expected unmanaged dir %s preserved, err=%v", unmanaged, err)
	}
}

func TestBundledExtractWhenAvailable(t *testing.T) {
	baseDir := t.TempDir()
	if !Available() {
		if _, _, err := Extract(baseDir); err == nil {
			t.Fatal("expected error when bundled binaries are not embedded")
		}
		return
	}

	v5, v6, err := Extract(baseDir)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	assertFileMatches(t, v5, v5Bytes)
	assertFileMatches(t, v6, v6Bytes)

	// 校验 ELF 魔数（linux 二进制）
	gotV5, _ := os.ReadFile(v5)
	gotV6, _ := os.ReadFile(v6)
	if !bytes.HasPrefix(gotV5, []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatalf("extracted v5 is not an ELF binary")
	}
	if !bytes.HasPrefix(gotV6, []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatalf("extracted v6 is not an ELF binary")
	}

	// 重复释放跳过
	oldTime := time.Now().Add(-5 * time.Minute).Truncate(time.Second)
	_ = os.Chtimes(v5, oldTime, oldTime)
	v5Again, _, err := Extract(baseDir)
	if err != nil {
		t.Fatalf("second Extract failed: %v", err)
	}
	if st, err := os.Stat(v5Again); err != nil || !st.ModTime().Equal(oldTime) {
		t.Fatalf("expected repeat Extract to skip rewrite, err=%v mtime=%v want=%v", err, st.ModTime(), oldTime)
	}

	// 损坏后重新释放
	if err := os.WriteFile(v6, []byte("broken"), 0o755); err != nil {
		t.Fatalf("corrupt v6: %v", err)
	}
	if _, v6Fixed, err := Extract(baseDir); err != nil {
		t.Fatalf("re-Extract after corruption failed: %v", err)
	} else {
		assertFileMatches(t, v6Fixed, v6Bytes)
	}
}

func assertFileMatches(t *testing.T, path string, want []byte) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected %s executable, mode=%o", path, st.Mode().Perm())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if sha256.Sum256(got) != sha256.Sum256(want) {
		t.Fatalf("sha256 mismatch for %s", path)
	}
}
