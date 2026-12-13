package hub

import (
	"testing"
)

// TestR4_H07_ScopeIntervalSeparation 验证 R4-H07：
// 撤销后 8 天保留期内到达的报告：撤销前 1 小时样本放行（scopeAllowed），撤销后 1 天的新样本明确拒绝（scopeDenied）。
func TestR4_H07_ScopeIntervalSeparation(t *testing.T) {
	const (
		retentionSec = 8 * 86400
		day          = 86400
	)

	// 撤销后保留期内到达：区分撤销前样本与撤销后新样本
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
}
