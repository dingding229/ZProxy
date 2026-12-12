package manager

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func TestR220_AppliedPersistFailureReportedAndRetriable(t *testing.T) {
	dataDir := t.TempDir()
	mgr := New(dataDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	// 在 applied.json 位置放置一个非空目录，使 os.Rename 必然失败（即使在 root 容器中也生效）
	appliedPath := filepath.Join(dataDir, "applied.json")
	if err := os.MkdirAll(filepath.Join(appliedPath, "blocker"), 0o755); err != nil {
		t.Fatalf("create blocker dir: %v", err)
	}

	cfg := wire.ConfigApply{
		Revision: 7,
	}
	res := mgr.Apply(context.Background(), cfg)
	if res.OK {
		t.Fatalf("expected Apply OK=false when applied.json persistence fails, got %+v", res)
	}
	if mgr.RuntimeRevision() != 7 {
		t.Fatalf("expected RuntimeRevision=7 (runtime succeeded), got %d", mgr.RuntimeRevision())
	}
	if mgr.Revision() != 0 {
		t.Fatalf("expected persisted Revision=0 until applied.json succeeds, got %d", mgr.Revision())
	}
	foundPersistErr := false
	for _, ie := range res.Errors {
		if ie.Tag == "applied.json" {
			foundPersistErr = true
		}
	}
	if !foundPersistErr {
		t.Fatalf("expected applied.json error in ConfigResult, got %+v", res.Errors)
	}

	// 恢复磁盘并单独重试持久化：必须成功推进 Revision 且落盘 applied.json
	if err := os.RemoveAll(appliedPath); err != nil {
		t.Fatalf("remove blocker dir: %v", err)
	}
	retryRes, ok := mgr.RetryPersistApplied()
	if !ok || !retryRes.OK || retryRes.Revision != 7 {
		t.Fatalf("RetryPersistApplied failed: ok=%v res=%+v", ok, retryRes)
	}
	if mgr.Revision() != 7 {
		t.Fatalf("expected persisted Revision=7 after retry, got %d", mgr.Revision())
	}
	if st, err := os.Stat(appliedPath); err != nil || st.IsDir() || st.Size() == 0 {
		t.Fatalf("expected applied.json persisted on disk, err=%v st=%v", err, st)
	}
}
