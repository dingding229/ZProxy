package accesslog

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

// A04：传入超大 cursorSkip 不得发生整型溢出触发 makeslice panic。
func TestFinal_A04_AccessLogCursorSkipOverflow(t *testing.T) {
	dir := t.TempDir()
	// 1700000000 对应 2023-11-14 UTC
	line := `{"t":1700000000,"u":1,"in":"vless-1","d":"example.com","p":443,"up":1,"dn":1}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "access-20231114.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	resp := QueryDir(context.Background(), dir, wire.AccessLogQuery{
		UserID:  1,
		GroupBy: "none",
		Limit:   50,
		Cursor:  fmt.Sprintf("1700000000:%d", math.MaxInt),
	}, 0, 0)
	if !resp.Truncated {
		t.Fatalf("expected Truncated=true for oversized cursorSkip")
	}
	if len(resp.Entries) != 0 {
		t.Fatalf("expected 0 entries for huge cursorSkip, got %d", len(resp.Entries))
	}
}
