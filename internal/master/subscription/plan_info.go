package subscription

import (
	"fmt"
	"math"
	"strings"
	"time"

	"zproxy/internal/master/store"
)

const (
	infoNodeServer   = "127.0.0.1"
	infoNodePort     = 1
	infoNodeMethod   = "aes-128-gcm"
	infoNodePassword = "zproxy-info"
)

// PlanInfo 汇总用户当前套餐的订阅展示信息（用于 subscription-userinfo 响应头与可选信息节点）。
type PlanInfo struct {
	HasPlans    bool  // 用户是否存在任意 user_plans 记录（不论状态）
	ActiveCount int   // 当前 status=active 的套餐数量
	UsedBytes   int64 // 所有 active 套餐本周期折算用量之和
	TotalBytes  int64 // 所有有限额 active 套餐 (quota_bytes + extra_bytes) 之和
	Unlimited   bool  // 是否存在任一不限量（quota_bytes == 0）的 active 套餐
	ExpireAt    int64 // 所有 active 套餐中最晚的到期时间（Unix 秒）；0 表示全部永久或无 active 套餐
}

// SummarizeUserPlans 按 docs/design/plans.md §1.6 规则汇总用户套餐信息。
func SummarizeUserPlans(plans []store.UserPlan) PlanInfo {
	if len(plans) == 0 {
		return PlanInfo{}
	}
	info := PlanInfo{HasPlans: true}
	for _, up := range plans {
		if up.Status != store.PlanStatusActive {
			continue
		}
		info.ActiveCount++
		if up.UsedBytes > 0 {
			info.UsedBytes += up.UsedBytes
		}
		if up.QuotaBytes <= 0 {
			info.Unlimited = true
		} else {
			eff := up.QuotaBytes + up.ExtraBytes
			if eff > 0 {
				info.TotalBytes += eff
			}
		}
		if up.ExpiresAt > info.ExpireAt {
			info.ExpireAt = up.ExpiresAt
		}
	}
	return info
}

// FormatUserInfoHeader 生成符合客户端惯例的 subscription-userinfo 响应头值：
// - 无套餐用户：保持 M7 原行为（upload=<rawUp>; download=<rawDown>; total=0）；
// - 有套餐用户：
//   - upload + download = 所有 active 套餐本周期折算用量之和（按用户原始上/下行比例近似拆分；原始流量为 0 时归入 download）；
//   - total = 有限额 active 套餐 (quota_bytes + extra_bytes) 之和；任一 active 套餐不限量则省略 total；
//   - expire = 所有 active 套餐中最晚的到期时间；全部永久（或无 active 套餐）则省略 expire。
func FormatUserInfoHeader(info PlanInfo, rawUp, rawDown int64) string {
	if !info.HasPlans {
		return fmt.Sprintf("upload=%d; download=%d; total=0", maxInt64(0, rawUp), maxInt64(0, rawDown))
	}

	used := maxInt64(0, info.UsedBytes)
	up, down := splitUsedByRawRatio(used, rawUp, rawDown)

	parts := []string{
		fmt.Sprintf("upload=%d", up),
		fmt.Sprintf("download=%d", down),
	}
	if !info.Unlimited {
		parts = append(parts, fmt.Sprintf("total=%d", maxInt64(0, info.TotalBytes)))
	}
	if info.ExpireAt > 0 {
		parts = append(parts, fmt.Sprintf("expire=%d", info.ExpireAt))
	}
	return strings.Join(parts, "; ")
}

func splitUsedByRawRatio(used, rawUp, rawDown int64) (int64, int64) {
	if used <= 0 {
		return 0, 0
	}
	rUp := maxInt64(0, rawUp)
	rDown := maxInt64(0, rawDown)
	rawTotal := rUp + rDown
	if rawTotal <= 0 {
		return 0, used
	}
	up := int64(math.Round(float64(used) * (float64(rUp) / float64(rawTotal))))
	if up < 0 {
		up = 0
	} else if up > used {
		up = used
	}
	return up, used - up
}

// BuildPlanInfoNodes 生成「剩余流量 / 到期日」不可连接信息占位节点。
// 仅对有套餐的用户生成；无套餐用户返回 nil。
func BuildPlanInfoNodes(info PlanInfo, loc *time.Location) []Node {
	if !info.HasPlans {
		return nil
	}
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	if info.ActiveCount == 0 {
		return []Node{
			newInfoNode("剩余流量：0 B（无可用套餐）"),
		}
	}

	var trafficLabel string
	if info.Unlimited {
		trafficLabel = "剩余流量：不限量"
	} else {
		rem := info.TotalBytes - info.UsedBytes
		if rem < 0 {
			rem = 0
		}
		trafficLabel = "剩余流量：" + formatPlanBytes(rem)
	}

	var expireLabel string
	if info.ExpireAt <= 0 {
		expireLabel = "到期时间：永久有效"
	} else {
		expireLabel = "到期时间：" + time.Unix(info.ExpireAt, 0).In(loc).Format("2006-01-02")
	}

	return []Node{
		newInfoNode(trafficLabel),
		newInfoNode(expireLabel),
	}
}

func newInfoNode(name string) Node {
	return Node{
		Name:     name,
		Entry:    EntryInfo,
		InfoOnly: true,
		Protocol: ProtoInfo,
		Server:   infoNodeServer,
		Port:     infoNodePort,
		Method:   infoNodeMethod,
		Password: infoNodePassword,
	}
}

func formatPlanBytes(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
		tb = 1024 * gb
	)
	switch {
	case b >= tb:
		return fmt.Sprintf("%.2f TB", float64(b)/float64(tb))
	case b >= gb:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.2f MB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.2f KB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
