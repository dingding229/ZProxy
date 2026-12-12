package store

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	SettingSubLeakWindowHours      = "sub_leak_window_hours"
	SettingSubLeakIPThreshold      = "sub_leak_ip_threshold"
	SettingSubLeakCountryThreshold = "sub_leak_country_threshold"

	DefaultSubLeakWindowHours      = 24
	DefaultSubLeakIPThreshold      = 5
	DefaultSubLeakCountryThreshold = 3
	SubFetchIPRetentionDays        = 30

	SubRiskNone = "none"
	SubRiskWarn = "warn"
)

// SubLeakConfig 描述订阅泄露检测的全局阈值配置。
type SubLeakConfig struct {
	WindowHours      int `json:"window_hours"`
	IPThreshold      int `json:"ip_threshold"`
	CountryThreshold int `json:"country_threshold"`
}

// SubFetchIP 表示某用户从某个来源 IP 拉取订阅的聚合记录。
type SubFetchIP struct {
	UserID      int64  `json:"user_id"`
	IP          string `json:"ip"`
	IPKey       string `json:"ip_key,omitempty"`
	CountryCode string `json:"country_code"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
	Count       int64  `json:"count"`
	LastUA      string `json:"last_ua"`
	ViaNode     bool   `json:"via_node"`
}

// SubLeakRiskSummary 描述某用户在统计窗口内的订阅拉取风险评估结果。
type SubLeakRiskSummary struct {
	Risk              string   `json:"risk"` // none | warn
	DistinctIPs       int      `json:"distinct_ips"`
	DistinctCountries int      `json:"distinct_countries"`
	Countries         []string `json:"countries"`
	ViaNodeCount      int      `json:"via_node_count"`
	WindowHours       int      `json:"window_hours"`
	IPThreshold       int      `json:"ip_threshold"`
	CountryThreshold  int      `json:"country_threshold"`
}

// SubFetchIPKey 计算风险统计用的来源归并键：IPv4 保持单地址，IPv6 按 /64 前缀归并（避免隐私扩展误报）。
func SubFetchIPKey(rawIP string) string {
	ip := strings.TrimSpace(rawIP)
	if ip == "" {
		return ""
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

// LoadSubLeakConfig 从 settings 加载订阅泄露检测阈值配置。
func (s *Store) LoadSubLeakConfig(ctx context.Context) SubLeakConfig {
	cfg := SubLeakConfig{
		WindowHours:      DefaultSubLeakWindowHours,
		IPThreshold:      DefaultSubLeakIPThreshold,
		CountryThreshold: DefaultSubLeakCountryThreshold,
	}
	if raw, err := s.GetSetting(ctx, SettingSubLeakWindowHours); err == nil && raw != "" {
		if n, perr := strconv.Atoi(strings.TrimSpace(raw)); perr == nil && n >= 1 && n <= 720 {
			cfg.WindowHours = n
		}
	}
	if raw, err := s.GetSetting(ctx, SettingSubLeakIPThreshold); err == nil && raw != "" {
		if n, perr := strconv.Atoi(strings.TrimSpace(raw)); perr == nil && n >= 1 && n <= 1000 {
			cfg.IPThreshold = n
		}
	}
	if raw, err := s.GetSetting(ctx, SettingSubLeakCountryThreshold); err == nil && raw != "" {
		if n, perr := strconv.Atoi(strings.TrimSpace(raw)); perr == nil && n >= 1 && n <= 100 {
			cfg.CountryThreshold = n
		}
	}
	return cfg
}

// UpsertSubFetchIP 记录或更新某用户从指定 IP 拉取订阅的聚合信息。
func (s *Store) UpsertSubFetchIP(ctx context.Context, userID int64, ip, countryCode, ua string, viaNode bool) error {
	return s.UpsertSubFetchIPForInstance(ctx, "", userID, ip, countryCode, ua, viaNode)
}

// UpsertSubFetchIPForInstance 在写事务内校验 db_instance_id 后记录或更新订阅拉取来源 IP（H08）。
func (s *Store) UpsertSubFetchIPForInstance(ctx context.Context, expectedDBInstanceID string, userID int64, ip, countryCode, ua string, viaNode bool) error {
	ip = strings.TrimSpace(ip)
	if userID <= 0 || ip == "" {
		return nil
	}
	ipKey := SubFetchIPKey(ip)
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if len(ua) > 512 {
		ua = ua[:512]
	}
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin upsert sub_fetch_ips (user=%d): %w", userID, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO sub_fetch_ips (user_id, ip, ip_key, country_code, first_seen, last_seen, count, last_ua, via_node)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(user_id, ip) DO UPDATE SET
			ip_key       = excluded.ip_key,
			country_code = CASE WHEN excluded.country_code != '' THEN excluded.country_code ELSE sub_fetch_ips.country_code END,
			last_seen    = excluded.last_seen,
			count        = sub_fetch_ips.count + 1,
			last_ua      = excluded.last_ua,
			via_node     = excluded.via_node`,
		userID, ip, ipKey, cc, now, now, ua, boolToInt(viaNode),
	)
	if err != nil {
		return fmt.Errorf("store: upsert sub_fetch_ips (user=%d): %w", userID, err)
	}
	return tx.Commit()
}

// ListSubFetchIPs 查询某用户在 sinceUnix 之后活跃的订阅拉取来源 IP 列表（按 last_seen 倒序）。
func (s *Store) ListSubFetchIPs(ctx context.Context, userID int64, sinceUnix int64) ([]SubFetchIP, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT user_id, ip, ip_key, country_code, first_seen, last_seen, count, last_ua, via_node
		  FROM sub_fetch_ips
		 WHERE user_id = ? AND last_seen >= ?
		 ORDER BY last_seen DESC, ip ASC`,
		userID, sinceUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list sub_fetch_ips for user %d: %w", userID, err)
	}
	defer rows.Close()
	out := make([]SubFetchIP, 0)
	for rows.Next() {
		var r SubFetchIP
		var viaNode int
		if err := rows.Scan(&r.UserID, &r.IP, &r.IPKey, &r.CountryCode, &r.FirstSeen, &r.LastSeen, &r.Count, &r.LastUA, &viaNode); err != nil {
			return nil, fmt.Errorf("store: scan sub_fetch_ip: %w", err)
		}
		if r.IPKey == "" {
			r.IPKey = SubFetchIPKey(r.IP)
		}
		r.ViaNode = viaNode != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// EvaluateSubLeakRisk 根据一组拉取来源记录和风险配置计算风险汇总（自动排除 via_node=true，IPv6 按 /64 归并计数）。
func EvaluateSubLeakRisk(rows []SubFetchIP, cfg SubLeakConfig) SubLeakRiskSummary {
	if cfg.WindowHours <= 0 {
		cfg.WindowHours = DefaultSubLeakWindowHours
	}
	if cfg.IPThreshold <= 0 {
		cfg.IPThreshold = DefaultSubLeakIPThreshold
	}
	if cfg.CountryThreshold <= 0 {
		cfg.CountryThreshold = DefaultSubLeakCountryThreshold
	}
	ipKeySet := make(map[string]struct{})
	countrySet := make(map[string]struct{})
	viaNodeCount := 0
	for _, r := range rows {
		if r.ViaNode {
			viaNodeCount++
			continue
		}
		key := strings.TrimSpace(r.IPKey)
		if key == "" {
			key = SubFetchIPKey(r.IP)
		}
		if key != "" {
			ipKeySet[key] = struct{}{}
		}
		if cc := strings.ToUpper(strings.TrimSpace(r.CountryCode)); cc != "" {
			countrySet[cc] = struct{}{}
		}
	}
	distinctIPs := len(ipKeySet)
	countries := make([]string, 0, len(countrySet))
	for cc := range countrySet {
		countries = append(countries, cc)
	}
	sort.Strings(countries)

	risk := SubRiskNone
	if distinctIPs >= cfg.IPThreshold || len(countries) >= cfg.CountryThreshold {
		risk = SubRiskWarn
	}
	return SubLeakRiskSummary{
		Risk:              risk,
		DistinctIPs:       distinctIPs,
		DistinctCountries: len(countries),
		Countries:         countries,
		ViaNodeCount:      viaNodeCount,
		WindowHours:       cfg.WindowHours,
		IPThreshold:       cfg.IPThreshold,
		CountryThreshold:  cfg.CountryThreshold,
	}
}

// ComputeUserSubRisk 在风险统计窗口内计算单个用户的订阅泄露风险汇总。
func (s *Store) ComputeUserSubRisk(ctx context.Context, userID int64, cfg SubLeakConfig) (SubLeakRiskSummary, error) {
	if cfg.WindowHours <= 0 {
		cfg.WindowHours = DefaultSubLeakWindowHours
	}
	since := Now() - int64(cfg.WindowHours)*3600
	rows, err := s.ListSubFetchIPs(ctx, userID, since)
	if err != nil {
		return SubLeakRiskSummary{}, err
	}
	return EvaluateSubLeakRisk(rows, cfg), nil
}

// ComputeAllUsersSubRisk 用单条聚合 SQL 批量计算所有存在风险用户的 sub_risk（IPv6 按 ip_key 归并，仅返回 "warn" 的用户 ID）。
func (s *Store) ComputeAllUsersSubRisk(ctx context.Context, cfg SubLeakConfig) (map[int64]string, error) {
	if cfg.WindowHours <= 0 {
		cfg.WindowHours = DefaultSubLeakWindowHours
	}
	if cfg.IPThreshold <= 0 {
		cfg.IPThreshold = DefaultSubLeakIPThreshold
	}
	if cfg.CountryThreshold <= 0 {
		cfg.CountryThreshold = DefaultSubLeakCountryThreshold
	}
	since := Now() - int64(cfg.WindowHours)*3600
	rows, err := s.DB.QueryContext(ctx, `
		SELECT user_id,
		       COUNT(DISTINCT CASE WHEN ip_key != '' THEN ip_key ELSE ip END) AS ip_cnt,
		       COUNT(DISTINCT CASE WHEN country_code != '' THEN country_code END) AS cc_cnt
		  FROM sub_fetch_ips
		 WHERE via_node = 0 AND last_seen >= ?
		 GROUP BY user_id
		HAVING ip_cnt >= ? OR cc_cnt >= ?`,
		since, cfg.IPThreshold, cfg.CountryThreshold,
	)
	if err != nil {
		return nil, fmt.Errorf("store: compute all users sub risk: %w", err)
	}
	defer rows.Close()
	out := make(map[int64]string)
	for rows.Next() {
		var uid int64
		var ipCnt, ccCnt int
		if err := rows.Scan(&uid, &ipCnt, &ccCnt); err != nil {
			return nil, fmt.Errorf("store: scan user sub risk: %w", err)
		}
		out[uid] = SubRiskWarn
	}
	return out, rows.Err()
}

// DeleteSubFetchIPsByUser 清空某用户的全部订阅拉取来源记录（用于重置订阅链接后消除旧风险残留）。
func (s *Store) DeleteSubFetchIPsByUser(ctx context.Context, userID int64) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM sub_fetch_ips WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: delete sub_fetch_ips for user %d: %w", userID, err)
	}
	return nil
}

// CleanupOldSubFetchIPs 分批删除 last_seen 早于 cutoffUnix 的过期订阅拉取 IP 记录。
func (s *Store) CleanupOldSubFetchIPs(ctx context.Context, cutoffUnix int64) (int64, error) {
	n, err := s.deleteBatched(ctx, "sub_fetch_ips", "last_seen < ?", cutoffUnix)
	if err != nil {
		return n, fmt.Errorf("store: cleanup old sub_fetch_ips: %w", err)
	}
	return n, nil
}
