package hub

import (
	"testing"
)

// TestR4_H07_ScopeIntervalSeparationAndLegacyIndeterminate 验证 R4-H07（旧代码必败）：
// 1. 撤销后 8 天保留期内到达的报告：撤销前 1 小时样本放行（scopeAllowed），撤销后 1 天的新样本明确拒绝（scopeDenied）；
// 2. 从 00052 迁移继承的负值哨兵（granted_at = -last_issued_at）：
//    >= last_issued_at - 300s 放行（scopeAllowed），早于该时刻因原始起点未知返回不确定（scopeIndeterminate）。
func TestR4_H07_ScopeIntervalSeparationAndLegacyIndeterminate(t *testing.T) {
	const (
		retentionSec = 8 * 86400
		day          = 86400
	)

	// 1. 撤销后保留期内到达：区分撤销前样本与撤销后新样本
	grantedAt := int64(1700000000)
	revokedAt := grantedAt + 10*day
	arrivalAt := revokedAt + 2*day // 撤销后第 2 天到达（在 8 天查询保留期内）

	iv := scopeInterval{grantedAt: grantedAt, revokedAt: revokedAt}
	if v := iv.evaluate(revokedAt-3600, arrivalAt, retentionSec); v != scopeAllowed {
		t.Fatalf("R4-H07: pre-revoke sample arriving within 8d retention should be Allowed, got %v", v)
	}
	if v := iv.evaluate(revokedAt+day, arrivalAt, retentionSec); v != scopeDenied {
		t.Fatalf("R4-H07 violated: post-revoke new sample (+1d) should be Denied (not allowed by 8d retention), got %v", v)
	}
	if v := iv.evaluate(revokedAt-3600, revokedAt+9*day, retentionSec); v != scopeDenied {
		t.Fatalf("R4-H07: report arriving after 8d retention should be Denied, got %v", v)
	}

	// 2. 00052 迁移行（granted_at = -last_issued_at）：早于已知下发时刻标记永久缺证据待对账（scopeNeedsReconciliation），避免误删、盲目放行或堵死队列
	lastIssuedAt := int64(1705000000)
	legacyIV := scopeInterval{grantedAt: -lastIssuedAt, revokedAt: 0}
	if v := legacyIV.evaluate(lastIssuedAt+60, lastIssuedAt+120, retentionSec); v != scopeAllowed {
		t.Fatalf("R4-H07: legacy migrated row after last_issued_at should be Allowed, got %v", v)
	}
	if v := legacyIV.evaluate(lastIssuedAt-3600, lastIssuedAt+120, retentionSec); v != scopeNeedsReconciliation {
		t.Fatalf("R4-H07/R5-04 violated: legacy migrated row before last_issued_at (unknown grant start) should be NeedsReconciliation, got %v", v)
	}
}
