package bundled

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractGlibcArchiveAndCleanup(t *testing.T) {
	makeTarGz := func(files map[string][]byte) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for name, data := range files {
			if err := tw.WriteHeader(&tar.Header{
				Name:     name,
				Mode:     0o755,
				Size:     int64(len(data)),
				Typeflag: tar.TypeReg,
			}); err != nil {
				t.Fatalf("WriteHeader %s: %v", name, err)
			}
			if _, err := tw.Write(data); err != nil {
				t.Fatalf("Write %s: %v", name, err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatalf("tar close: %v", err)
		}
		if err := gz.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
		return buf.Bytes()
	}

	baseDir := t.TempDir()
	// 预先放一个旧版本受管目录和一个非受管目录
	staleDir := filepath.Join(baseDir, "000000000000")
	if err := os.MkdirAll(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(staleDir, managedMarker), []byte("000000000000\n"), 0o644)
	foreignDir := filepath.Join(baseDir, "keep-me")
	if err := os.MkdirAll(foreignDir, 0o755); err != nil {
		t.Fatal(err)
	}

	arc := makeTarGz(map[string][]byte{
		"ld-linux-x86-64.so.2": []byte("fake-loader"),
		"libc.so.6":            []byte("fake-libc"),
	})
	loader, libDir, err := extractGlibcArchive(baseDir, arc, "ld-linux-x86-64.so.2")
	if err != nil {
		t.Fatalf("extractGlibcArchive: %v", err)
	}
	if filepath.Dir(loader) != libDir {
		t.Fatalf("loader %q not inside libDir %q", loader, libDir)
	}
	if got, err := os.ReadFile(filepath.Join(libDir, "libc.so.6")); err != nil || string(got) != "fake-libc" {
		t.Fatalf("unexpected libc.so.6: %q err=%v", string(got), err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale managed dir removed, stat err=%v", err)
	}
	if _, err := os.Stat(foreignDir); err != nil {
		t.Fatalf("expected foreign dir preserved, stat err=%v", err)
	}
}
