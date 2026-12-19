package store

import (
	"context"
	"path/filepath"
	"testing"
)

// TestCodexAudit_H09_QuotaActionToggleBumpsRevisionBothDirections 验证 H09（store 层）：
// 已超额节点在 quota_action 仅告警（none）与停用入站（disable_inbounds）之间双向切换时，
// 事务内均会递增 nodes.revision。
func TestCodexAudit_H09_QuotaActionToggleBumpsRevisionBothDirections(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "quota-node", Address: "1.2.3.4", TokenHash: "tok-h09"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	// 将节点设置为已超额（quota=1000, calib=2000, exceeded=1, action=none）
	_, err = st.DB.ExecContext(ctx,
		`UPDATE nodes SET quota_bytes = 1000, quota_calib_bytes = 2000, quota_exceeded = 1, quota_action = ? WHERE id = ?`,
		QuotaActionNone, node.ID,
	)
	if err != nil {
		t.Fatalf("mark node exceeded: %v", err)
	}
	before, err := st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("get node: %v", err)
	}

	// 方向 1：none -> disable_inbounds（通过 UpdateNodeQuota）
	qcfg := NodeQuotaConfig{
		QuotaBytes:      1000,
		QuotaResetDay:   1,
		QuotaMode:       QuotaModeBoth,
		QuotaCalibBytes: 2000,
		QuotaAction:     QuotaActionDisableInbounds,
	}
	afterDisable, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, qcfg, nil)
	if err != nil {
		t.Fatalf("UpdateNodeQuota none->disable: %v", err)
	}
	if afterDisable.Revision <= before.Revision {
		t.Fatalf("expected revision bump on none->disable_inbounds: before=%d after=%d", before.Revision, afterDisable.Revision)
	}

	// 方向 2：disable_inbounds -> none（通过 UpdateNodeQuota）
	qcfg.QuotaAction = QuotaActionNone
	afterWarn, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, qcfg, nil)
	if err != nil {
		t.Fatalf("UpdateNodeQuota disable->none: %v", err)
	}
	if afterWarn.Revision <= afterDisable.Revision {
		t.Fatalf("expected revision bump on disable_inbounds->none: before=%d after=%d", afterDisable.Revision, afterWarn.Revision)
	}

	// 方向 3：通过 UpdateNodeConfigTx 再次双向切换
	n3, _, _, err := st.updateNodeConfigTx(ctx, node.ID, node.Name, node.Address, node.RelayAddress, true, "", true, "",
		node.Enabled, node.Sort, node.RouteSetID,
		NodeQuotaConfig{
			QuotaBytes:      1000,
			QuotaResetDay:   1,
			QuotaMode:       QuotaModeBoth,
			QuotaCalibBytes: 2000,
			QuotaAction:     QuotaActionDisableInbounds,
		}, nil,
	)
	if err != nil {
		t.Fatalf("UpdateNodeConfigTx none->disable: %v", err)
	}
	if n3.Revision <= afterWarn.Revision {
		t.Fatalf("UpdateNodeConfigTx none->disable_inbounds must bump revision: before=%d after=%d", afterWarn.Revision, n3.Revision)
	}

	n4, _, _, err := st.updateNodeConfigTx(ctx, node.ID, node.Name, node.Address, node.RelayAddress, true, "", true, "",
		node.Enabled, node.Sort, node.RouteSetID,
		NodeQuotaConfig{
			QuotaBytes:      1000,
			QuotaResetDay:   1,
			QuotaMode:       QuotaModeBoth,
			QuotaCalibBytes: 2000,
			QuotaAction:     QuotaActionNone,
		}, nil,
	)
	if err != nil {
		t.Fatalf("UpdateNodeConfigTx disable->none: %v", err)
	}
	if n4.Revision <= n3.Revision {
		t.Fatalf("UpdateNodeConfigTx disable_inbounds->none must bump revision: before=%d after=%d", n3.Revision, n4.Revision)
	}
}

// TestCodexAudit_L08_IPListRevisionMonotonic 验证 L08：
// 乱序调用 SaveIPListRevision 写入较小的版本号时，数据库持久化高水位不得倒退。
func TestCodexAudit_L08_IPListRevisionMonotonic(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	if err := st.SaveIPListRevision(ctx, 200); err != nil {
		t.Fatalf("save rev 200: %v", err)
	}
	// 乱序写入较小版本号 150
	if err := st.SaveIPListRevision(ctx, 150); err != nil {
		t.Fatalf("save rev 150: %v", err)
	}
	got, err := st.LoadIPListRevision(ctx)
	if err != nil {
		t.Fatalf("load rev: %v", err)
	}
	if got != 200 {
		t.Fatalf("IP list revision must not regress: want 200, got %d", got)
	}

	// 写入更大版本号（按数值比较，例如 1000 > 200，不能按字符串字典序比较）
	if err := st.SaveIPListRevision(ctx, 1000); err != nil {
		t.Fatalf("save rev 1000: %v", err)
	}
	got, err = st.LoadIPListRevision(ctx)
	if err != nil {
		t.Fatalf("load rev 1000: %v", err)
	}
	if got != 1000 {
		t.Fatalf("IP list revision must advance numerically (1000 > 200): want 1000, got %d", got)
	}
}
