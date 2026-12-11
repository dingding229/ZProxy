package logtail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadLastLinesHandlesOverlongLineWithoutDroppingTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	huge := strings.Repeat("x", maxLineBytes+2048)
	content := "line-1\n" + huge + "\nline-after-huge\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	lines, _, err := readLastLines(p, 10)
	if err != nil {
		t.Fatalf("readLastLines: %v", err)
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines including tail after huge line, got %d", len(lines))
	}
	if lines[2] != "line-after-huge" {
		t.Fatalf("tail line lost after overlong line: got %q", lines[2])
	}
	if len(lines[1]) > maxLineBytes {
		t.Fatalf("overlong line not truncated: len=%d", len(lines[1]))
	}
}

func TestReadNewLinesCapsSingleRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "burst.log")
	// 写超过 2 MiB 的数据，验证单次 readNewLines 不会无界一次性读完
	line := strings.Repeat("a", 1023) + "\n"
	var b strings.Builder
	for i := 0; i < 3000; i++ { // ~3 MiB
		b.WriteString(line)
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	lines, off, _, err := readNewLines(p, 0, "")
	if err != nil {
		t.Fatalf("readNewLines: %v", err)
	}
	if off <= 0 || off >= int64(b.Len()) {
		t.Fatalf("expected capped single read (< total %d), got off=%d", b.Len(), off)
	}
	if len(lines) == 0 {
		t.Fatalf("expected non-empty lines from first capped chunk")
	}
}
