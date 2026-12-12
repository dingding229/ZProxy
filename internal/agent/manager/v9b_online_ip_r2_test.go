package manager

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"zproxy/internal/wire"
)

// TestR2_14_SnellApplyFailureDoesNotAdvancePolicyRevision 复现 R2-14（Agent 侧）：
// Snell nft 应用失败时不得推进可上报的 PolicyRevision，确保主控继续重发直到所有执行器均生效。
func TestR2_14_SnellApplyFailureDoesNotAdvancePolicyRevision(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := New(dir, log)
	defer mgr.Close()

	// 1. 首次成功应用版本 5
	mgr.applySnellOnlineIPPolicy = func(context.Context, wire.OnlineIPPolicy) error {
		return nil
	}
	mgr.ApplyOnlineIPPolicy(context.Background(), wire.OnlineIPPolicy{Revision: 5})
	if got := mgr.CollectOnlineIPReport().PolicyRevision; got != 5 {
		t.Fatalf("expected PolicyRevision=5 after success, got %d", got)
	}

	// 2. 下发版本 10，模拟 Snell nft 规则应用失败 → 不得推进到 10，必须保持 5
	mgr.applySnellOnlineIPPolicy = func(context.Context, wire.OnlineIPPolicy) error {
		return errors.New("nft apply failed: permission denied")
	}
	mgr.ApplyOnlineIPPolicy(context.Background(), wire.OnlineIPPolicy{Revision: 10})
	if got := mgr.CollectOnlineIPReport().PolicyRevision; got != 5 {
		t.Fatalf("R2-14: PolicyRevision advanced to %d despite Snell nft failure (want 5)", got)
	}

	// 3. 重试下发版本 10 成功 → 正常推进到 10
	mgr.applySnellOnlineIPPolicy = func(context.Context, wire.OnlineIPPolicy) error {
		return nil
	}
	mgr.ApplyOnlineIPPolicy(context.Background(), wire.OnlineIPPolicy{Revision: 10})
	if got := mgr.CollectOnlineIPReport().PolicyRevision; got != 10 {
		t.Fatalf("expected PolicyRevision=10 after retry success, got %d", got)
	}
}
