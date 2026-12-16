// Package nft 管理 ZProxy 在宿主机/容器网络命名空间内的 nftables 规则。
//
// 硬性约束：所有操作严格限定在 `table inet zproxy` 内，绝不修改、清空或删除任何其他表。
// 采用「期望状态 + `nft -f -` 单批原子替换指定链」的方式同步规则：
//   - 端口跳跃使用 `chain prerouting`（type nat hook prerouting priority dstnat），仅 flush 该链，不影响计数链；
//   - M6 Snell 按端口流量计数使用 `chain snell_in` / `chain snell_out` 与命名计数器 `snell_in_<port>` / `snell_out_<port>`，
//     同步时保留已有端口的累计字节数，仅增删变更端口。
package nft

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultPortHopProbeBackoffBase = 5 * time.Second
	defaultPortHopProbeBackoffMax  = 5 * time.Minute
)

const TableName = "zproxy"

var (
	// ErrUnavailable 表示系统未安装 nft 命令。
	ErrUnavailable = errors.New("nft: nft binary not found")
	// ErrNoPermission 表示进程缺少操作 nftables 的权限（通常需要 CAP_NET_ADMIN）。
	ErrNoPermission = errors.New("nft: permission denied (requires CAP_NET_ADMIN)")
)

// PortHopRule 描述一条 Hysteria2 UDP 端口跳跃重定向规则。
// 在 table inet zproxy 的 prerouting 链中生成同时覆盖 IPv4/IPv6 的 redirect 规则。
type PortHopRule struct {
	Tag        string // 入站 tag，用于规则 comment 标识
	PortStart  int    // 起始 UDP 端口（含）
	PortEnd    int    // 结束 UDP 端口（含）
	TargetPort int    // 重定向目标监听端口
}

// PortCounter 描述 M6 Snell 单个独占端口的累计字节计数。
type PortCounter struct {
	Port      int
	UpBytes   uint64 // 客户端 -> 服务端（input dport <port>）
	DownBytes uint64 // 服务端 -> 客户端（output sport <port>）
}

// PortRule 描述 M6 Snell 单个独占端口的流量计数、限速与并发上限规则。
type PortRule struct {
	Port        int
	RateUpBps   uint64 // 客户端 -> 服务端限速（byte/s），0 表示不限
	RateDownBps uint64 // 服务端 -> 客户端限速（byte/s），0 表示不限
	MaxConns    int    // 并发连接上限，0 表示不限
}

// Runner 抽象 nft 命令执行，生产环境调用系统 nft，单元测试可注入假实现。
type Runner interface {
	Run(ctx context.Context, stdin string, args ...string) ([]byte, error)
}

type execRunner struct {
	lookPath func(string) (string, error)
}

func (r *execRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	lp := r.lookPath
	if lp == nil {
		lp = exec.LookPath
	}
	bin, err := lp("nft")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		low := strings.ToLower(msg)
		if strings.Contains(low, "operation not permitted") || strings.Contains(low, "permission denied") {
			return out.Bytes(), fmt.Errorf("%w: %s", ErrNoPermission, msg)
		}
		if msg != "" {
			return out.Bytes(), fmt.Errorf("nft %s: %s: %w", strings.Join(args, " "), msg, err)
		}
		return out.Bytes(), fmt.Errorf("nft %s: %w", strings.Join(args, " "), err)
	}
	return out.Bytes(), nil
}

// Manager 管理 `table inet zproxy` 内的端口跳跃规则与按端口流量计数器。
type Manager struct {
	runner Runner
	log    *slog.Logger

	mu                   sync.Mutex
	hasPortHops          bool
	portHopsReconciled   bool // M28/R2-21: 是否已在当前进程生命周期内与内核 prerouting 链完成对账
	desiredPortHops      []PortHopRule
	desiredPortHopGen    uint64
	portHopNeedsApply    bool
	portHopProbeFailures int
	portHopProbeNextAt   time.Time
	portHopLastErr       string
	portHopUnavailable   bool
	portHopNoPermission  bool
	nowFn                func() time.Time
	probeBackoffBase     time.Duration
	probeBackoffMax      time.Duration
	managedPorts         map[int]PortRule
	tableManaged         bool
	detached             bool // FA-A-H03：平滑升级交接后脱离表所有权，Close 时不再删除已被新进程接管的 inet zproxy 表
}

// Detach 标记当前进程放弃 table inet zproxy 所有权（平滑升级交接后调用，Close 不再删表）。
func (m *Manager) Detach() {
	m.mu.Lock()
	m.detached = true
	m.mu.Unlock()
}

// Reattach 在平滑切换失败回滚后恢复 table inet zproxy 所有权。
func (m *Manager) Reattach() {
	m.mu.Lock()
	m.detached = false
	m.mu.Unlock()
}

// PortHopReconcileStatus 描述 Hysteria2 跳跃链残留对账的当前可见状态（N20）。
type PortHopReconcileStatus struct {
	Pending      bool
	Unavailable  bool
	NoPermission bool
	Failures     int
	LastError    string
	NextAt       time.Time
}

// PortHopStatus 返回跳跃链残留对账状态快照（N20 / R4-M04）。
func (m *Manager) PortHopStatus() PortHopReconcileStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return PortHopReconcileStatus{
		Pending:      !m.detached && (!m.portHopsReconciled || m.portHopNeedsApply) && m.portHopProbeFailures > 0,
		Unavailable:  m.portHopUnavailable,
		NoPermission: m.portHopNoPermission,
		Failures:     m.portHopProbeFailures,
		LastError:    m.portHopLastErr,
		NextAt:       m.portHopProbeNextAt,
	}
}

// PortHopReconcilePending 返回是否仍有待对账或待重试的跳跃链任务（N20 / R4-M04）。
func (m *Manager) PortHopReconcilePending() bool {
	m.mu.Lock()
	pending := !m.detached && (!m.portHopsReconciled || m.portHopNeedsApply) && m.portHopProbeFailures > 0
	m.mu.Unlock()
	return pending
}

// RetryPendingPortHops 供后台维护循环到期重试待对账/待应用的跳跃链规则（N20 / R4-M04）。
// 检查与应用在同一 m.mu 锁内按最新期望配置代次完成，杜绝旧空重试覆盖新非空规则。
// 返回 (reconciled, err)；一旦对账/应用完成即返回 reconciled=true，调用方可休眠维护循环。
func (m *Manager) RetryPendingPortHops(ctx context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.detached {
		return true, nil
	}
	if m.portHopsReconciled && !m.portHopNeedsApply {
		return true, nil
	}
	err := m.applyPortHopsLocked(ctx, m.desiredPortHops, true)
	return m.portHopsReconciled && !m.portHopNeedsApply, err
}

func (m *Manager) recordPortHopFailureLocked(now time.Time, err error) time.Duration {
	m.portHopsReconciled = false
	m.portHopNeedsApply = true
	m.portHopProbeFailures++
	delay := m.probeBackoff(m.portHopProbeFailures)
	m.portHopProbeNextAt = now.Add(delay)
	m.portHopLastErr = err.Error()
	m.portHopUnavailable = errors.Is(err, ErrUnavailable)
	m.portHopNoPermission = errors.Is(err, ErrNoPermission)
	return delay
}

func (m *Manager) clearPortHopPendingLocked() {
	m.portHopsReconciled = true
	m.portHopNeedsApply = false
	m.portHopProbeFailures = 0
	m.portHopProbeNextAt = time.Time{}
	m.portHopLastErr = ""
	m.portHopUnavailable = false
	m.portHopNoPermission = false
}

// New 使用系统 nft 命令构造 Manager。
func New(log *slog.Logger) *Manager {
	return NewWithRunner(&execRunner{}, log)
}

// NewWithRunner 使用自定义 Runner 构造 Manager（供单元测试使用）。
func NewWithRunner(runner Runner, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		runner:           runner,
		log:              log.With("component", "nft"),
		nowFn:            time.Now,
		probeBackoffBase: defaultPortHopProbeBackoffBase,
		probeBackoffMax:  defaultPortHopProbeBackoffMax,
		managedPorts:     make(map[int]PortRule),
	}
}

// SetPortHopBackoffForTest 覆盖端口跳跃对账退避参数（仅用于跨包单元测试）。
func (m *Manager) SetPortHopBackoffForTest(base, maxDelay time.Duration) {
	m.mu.Lock()
	m.probeBackoffBase = base
	m.probeBackoffMax = maxDelay
	m.mu.Unlock()
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m *Manager) probeBackoff(failures int) time.Duration {
	base := m.probeBackoffBase
	if base <= 0 {
		base = defaultPortHopProbeBackoffBase
	}
	maxDelay := m.probeBackoffMax
	if maxDelay <= 0 {
		maxDelay = defaultPortHopProbeBackoffMax
	}
	if maxDelay < base {
		maxDelay = base
	}
	if failures <= 1 {
		return base
	}
	d := base
	for i := 1; i < failures; i++ {
		if d >= maxDelay/2 {
			return maxDelay
		}
		d *= 2
	}
	return d
}

// isNFTNotFoundErr 仅当 nft 明确回报目标表/链不存在时返回 true（R2-21）。
// 超时、权限不足、nft 暂不可用等错误一律返回 false，保留对账待办以便退避重试。
func isNFTNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrUnavailable) ||
		errors.Is(err, ErrNoPermission) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "no such file or directory") ||
		strings.Contains(low, "does not exist")
}

// Available 检查系统是否可用 nft 且具备管理 table inet zproxy 的权限。
func (m *Manager) Available(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.runner.Run(ctx, "add table inet "+TableName+"\n", "-f", "-")
	if err != nil {
		return err
	}
	m.tableManaged = true
	return nil
}

// SyncPortHops 按期望状态原子替换 table inet zproxy 内的 prerouting 链。
// 当 hops 为空且此前未配置过端口跳跃时，直接返回 nil（避免在无 nft 环境下产生无关告警）。
func (m *Manager) SyncPortHops(ctx context.Context, hops []PortHopRule) error {
	for _, h := range hops {
		if h.PortStart < 1 || h.PortStart > 65535 || h.PortEnd < h.PortStart || h.PortEnd > 65535 {
			return fmt.Errorf("nft: invalid port hop range %d-%d for %q", h.PortStart, h.PortEnd, h.Tag)
		}
		if h.TargetPort < 1 || h.TargetPort > 65535 {
			return fmt.Errorf("nft: invalid target port %d for %q", h.TargetPort, h.Tag)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.detached {
		return nil
	}
	m.desiredPortHops = append([]PortHopRule(nil), hops...)
	m.desiredPortHopGen++
	return m.applyPortHopsLocked(ctx, m.desiredPortHops, false)
}

func (m *Manager) applyPortHopsLocked(ctx context.Context, hops []PortHopRule, isRetry bool) error {
	now := m.now()
	if len(hops) == 0 && !m.hasPortHops {
		if m.portHopsReconciled && !m.portHopNeedsApply {
			return nil
		}
		if !m.portHopProbeNextAt.IsZero() && now.Before(m.portHopProbeNextAt) {
			return nil
		}
		// M28 / R2-21 / R4-M04 / DIAGFIX2-B1：启动/接管后首次遇到空期望集合时，主动探测内核是否存在残留的 inet zproxy prerouting 链；
		// 仅明确「不存在」或本机未安装 nft（ErrUnavailable）才记为已对账（未装 nft 不可能存在残留跳跃链，不应反复重试刷屏）；
		// 超时、无权限、其他临时错误保留待办并指数退避重试；若链存在则必须执行一次空期望 flush 清理残留规则。
		if _, err := m.runner.Run(ctx, "", "list", "chain", "inet", TableName, "prerouting"); err != nil {
			if isNFTNotFoundErr(err) || errors.Is(err, ErrUnavailable) {
				m.clearPortHopPendingLocked()
				return nil
			}
			delay := m.recordPortHopFailureLocked(now, err)
			m.log.Debug("nft port hop stale chain probe failed; keeping reconciliation pending with backoff",
				"failures", m.portHopProbeFailures, "retry_after", delay, "err", err)
			return err
		}
	} else if isRetry {
		if !m.portHopProbeNextAt.IsZero() && now.Before(m.portHopProbeNextAt) {
			return nil
		}
	}

	script := buildPortHopScript(hops)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		delay := m.recordPortHopFailureLocked(now, err)
		m.log.Debug("nft port hop script apply failed; keeping reconciliation pending with backoff",
			"desired_count", len(hops), "gen", m.desiredPortHopGen, "failures", m.portHopProbeFailures, "retry_after", delay, "err", err)
		return err
	}
	m.tableManaged = true
	m.hasPortHops = len(hops) > 0
	m.clearPortHopPendingLocked()
	return nil
}

// EnsurePortCounters 按期望端口集合同步 M6 Snell 流量计数链与命名计数器。
// 已存在端口的命名计数器会被保留（不重置累计值）；不再在 ports 中的旧端口会被删除。
func (m *Manager) EnsurePortCounters(ctx context.Context, ports []int) error {
	rules := make([]PortRule, 0, len(ports))
	for _, p := range ports {
		rules = append(rules, PortRule{Port: p})
	}
	return m.EnsurePortRules(ctx, rules)
}

// EnsurePortRules 按期望端口规则集合同步 M6 Snell 流量计数链、限速规则与并发上限规则。
// 已存在端口的命名计数器会被保留（不重置累计值）；热更新限速或并发上限不中断现有连接。
func (m *Manager) EnsurePortRules(ctx context.Context, rules []PortRule) error {
	desired := make(map[int]PortRule, len(rules))
	sorted := make([]PortRule, 0, len(rules))
	for _, r := range rules {
		if r.Port < 1 || r.Port > 65535 {
			return fmt.Errorf("nft: invalid counter port %d", r.Port)
		}
		if _, dup := desired[r.Port]; dup {
			continue
		}
		desired[r.Port] = r
		sorted = append(sorted, r)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Port < sorted[j].Port })

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(sorted) == 0 && len(m.managedPorts) == 0 {
		return nil
	}

	var obsolete []int
	for p := range m.managedPorts {
		if _, ok := desired[p]; !ok {
			obsolete = append(obsolete, p)
		}
	}
	sort.Ints(obsolete)

	script := buildPortRulesScript(sorted, obsolete)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		return err
	}
	m.tableManaged = true
	m.managedPorts = desired
	return nil
}

// DeletePortCounters 删除指定端口的计数规则与命名计数器，其余已托管端口保持其原有规则（含限速与最大连接数）。
func (m *Manager) DeletePortCounters(ctx context.Context, ports []int) error {
	if len(ports) == 0 {
		return nil
	}
	rm := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		rm[p] = struct{}{}
	}

	m.mu.Lock()
	remaining := make([]PortRule, 0, len(m.managedPorts))
	for p, rule := range m.managedPorts {
		if _, del := rm[p]; !del {
			remaining = append(remaining, rule)
		}
	}
	m.mu.Unlock()

	return m.EnsurePortRules(ctx, remaining)
}

// ReadPortCounters 读取 table inet zproxy 中所有 snell 命名计数器的累计字节数。
func (m *Manager) ReadPortCounters(ctx context.Context) (map[int]PortCounter, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out, err := m.runner.Run(ctx, "", "-j", "list", "counters", "table", "inet", TableName)
	if err != nil {
		return nil, err
	}
	return parsePortCountersJSON(out)
}

// Close 在 Agent 退出时清理 table inet zproxy（仅当本实例创建或接管过该表时执行）。
func (m *Manager) Close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.detached {
		return nil
	}
	if !m.tableManaged && !m.hasPortHops && len(m.managedPorts) == 0 {
		return nil
	}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", TableName, TableName)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		return err
	}
	m.tableManaged = false
	m.hasPortHops = false
	m.managedPorts = make(map[int]PortRule)
	return nil
}

func buildPortHopScript(hops []PortHopRule) string {
	sorted := append([]PortHopRule(nil), hops...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Tag != sorted[j].Tag {
			return sorted[i].Tag < sorted[j].Tag
		}
		if sorted[i].PortStart != sorted[j].PortStart {
			return sorted[i].PortStart < sorted[j].PortStart
		}
		return sorted[i].TargetPort < sorted[j].TargetPort
	})

	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", TableName)
	fmt.Fprintf(&b, "add chain inet %s prerouting { type nat hook prerouting priority dstnat; policy accept; }\n", TableName)
	fmt.Fprintf(&b, "flush chain inet %s prerouting\n", TableName)
	for _, h := range sorted {
		comment := sanitizeComment(h.Tag)
		fmt.Fprintf(&b, "add rule inet %s prerouting udp dport %d-%d redirect to :%d comment \"zproxy:hop:%s\"\n",
			TableName, h.PortStart, h.PortEnd, h.TargetPort, comment)
	}
	return b.String()
}

func nftRateBurst(rateBps uint64) uint64 {
	burst := rateBps / 4
	if burst < 16*1024 {
		burst = 16 * 1024
	}
	if burst > 4*1024*1024 {
		burst = 4 * 1024 * 1024
	}
	return burst
}

func buildPortRulesScript(desired []PortRule, obsolete []int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", TableName)
	fmt.Fprintf(&b, "add chain inet %s snell_in { type filter hook input priority filter; policy accept; }\n", TableName)
	fmt.Fprintf(&b, "add chain inet %s snell_out { type filter hook output priority filter; policy accept; }\n", TableName)
	fmt.Fprintf(&b, "flush chain inet %s snell_in\n", TableName)
	fmt.Fprintf(&b, "flush chain inet %s snell_out\n", TableName)

	// add counter 对已存在的命名计数器是幂等操作，不会清零累计值。
	for _, r := range desired {
		p := r.Port
		fmt.Fprintf(&b, "add counter inet %s snell_in_%d\n", TableName, p)
		fmt.Fprintf(&b, "add counter inet %s snell_out_%d\n", TableName, p)
		if r.MaxConns > 0 {
			fmt.Fprintf(&b, "add rule inet %s snell_in meta l4proto { tcp, udp } th dport %d ct state new ct count over %d drop\n",
				TableName, p, r.MaxConns)
		}
		if r.RateUpBps > 0 {
			fmt.Fprintf(&b, "add rule inet %s snell_in meta l4proto { tcp, udp } th dport %d limit rate over %d bytes/second burst %d bytes drop\n",
				TableName, p, r.RateUpBps, nftRateBurst(r.RateUpBps))
		}
		fmt.Fprintf(&b, "add rule inet %s snell_in tcp dport %d counter name \"snell_in_%d\"\n", TableName, p, p)
		fmt.Fprintf(&b, "add rule inet %s snell_in udp dport %d counter name \"snell_in_%d\"\n", TableName, p, p)
		if r.RateDownBps > 0 {
			fmt.Fprintf(&b, "add rule inet %s snell_out meta l4proto { tcp, udp } th sport %d limit rate over %d bytes/second burst %d bytes drop\n",
				TableName, p, r.RateDownBps, nftRateBurst(r.RateDownBps))
		}
		fmt.Fprintf(&b, "add rule inet %s snell_out tcp sport %d counter name \"snell_out_%d\"\n", TableName, p, p)
		fmt.Fprintf(&b, "add rule inet %s snell_out udp sport %d counter name \"snell_out_%d\"\n", TableName, p, p)
	}

	// 必须在 flush chain 之后再 delete counter，避免计数器仍被规则引用导致删除失败。
	for _, p := range obsolete {
		fmt.Fprintf(&b, "delete counter inet %s snell_in_%d\n", TableName, p)
		fmt.Fprintf(&b, "delete counter inet %s snell_out_%d\n", TableName, p)
	}
	return b.String()
}

type nftJSONDoc struct {
	NFTables []struct {
		Counter *struct {
			Family  string `json:"family"`
			Table   string `json:"table"`
			Name    string `json:"name"`
			Packets uint64 `json:"packets"`
			Bytes   uint64 `json:"bytes"`
		} `json:"counter"`
	} `json:"nftables"`
}

func parsePortCountersJSON(raw []byte) (map[int]PortCounter, error) {
	var doc nftJSONDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("nft: parse counters json: %w", err)
	}
	res := make(map[int]PortCounter)
	for _, item := range doc.NFTables {
		c := item.Counter
		if c == nil || c.Table != TableName {
			continue
		}
		if rest, ok := strings.CutPrefix(c.Name, "snell_in_"); ok {
			p, err := strconv.Atoi(rest)
			if err != nil {
				continue
			}
			pc := res[p]
			pc.Port = p
			pc.UpBytes = c.Bytes
			res[p] = pc
		} else if rest, ok := strings.CutPrefix(c.Name, "snell_out_"); ok {
			p, err := strconv.Atoi(rest)
			if err != nil {
				continue
			}
			pc := res[p]
			pc.Port = p
			pc.DownBytes = c.Bytes
			res[p] = pc
		}
	}
	return res, nil
}

func sanitizeComment(s string) string {
	s = strings.ReplaceAll(s, `\`, "")
	s = strings.ReplaceAll(s, `"`, "")
	s = strings.ReplaceAll(s, ";", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}
