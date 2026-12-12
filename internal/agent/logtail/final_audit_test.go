package logtail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A03：>2 MiB 日志文件 readLastLines 必须返回末尾真实日志与准确 endOff，不得错位丢弃末尾 2 MiB。
func TestFinal_A03_LogtailReadLastLinesLargeFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	// 写入约 3 MiB 旧日志 + 末尾标记行
	chunk := strings.Repeat("old-log-line-padding-0123456789\n", 1024) // ~32 KiB
	for i := 0; i < 96; i++ {
		if _, err := f.WriteString(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.WriteString("TAIL_SENTINEL_LINE\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	lines, endOff, err := readLastLines(p, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 || lines[len(lines)-1] != "TAIL_SENTINEL_LINE" {
		t.Fatalf("A03 reproduced: expected last line TAIL_SENTINEL_LINE, got %q", lines)
	}
	if endOff != st.Size() {
		t.Fatalf("expected endOff=%d, got %d", st.Size(), endOff)
	}
}

// A11：readNewLines 对超长无换行内容及超长完整行均须施加 maxLineBytes 上限。
func TestFinal_A11_ReadNewLinesCapsPartialAndLineLength(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	oversized := strings.Repeat("x", maxLineBytes*2)
	if err := os.WriteFile(p, []byte(oversized), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, off, rem, err := readNewLines(p, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 0 {
		t.Fatalf("expected 0 complete lines, got %d", len(lines))
	}
	if len(rem) > maxLineBytes {
		t.Fatalf("A11 reproduced: partial rem len %d exceeds maxLineBytes %d", len(rem), maxLineBytes)
	}

	// 追加超长完整行
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(oversized + "\n")
	_ = f.Close()

	lines2, _, rem2, err := readNewLines(p, off, rem)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines2) != 1 || len(lines2[0]) > maxLineBytes {
		t.Fatalf("A11 reproduced: complete line len %d exceeds maxLineBytes %d", len(lines2[0]), maxLineBytes)
	}
	if rem2 != "" {
		t.Fatalf("expected empty rem, got len %d", len(rem2))
	}
}
