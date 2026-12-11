// Package diag 实现 Agent 侧只读节点一键自检（DIAG1）。
// 所有检查项均为只读操作，支持依赖注入、独立 5 秒超时、整体 20 秒超时以及单项 panic 隔离。
package diag

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/snell"
	"zproxy/internal/agent/sysinfo"
	"zproxy/internal/wire"
)

const (
	DefaultTotalTimeout = 20 * time.Second
	DefaultItemTimeout  = 5 * time.Second
)

// FSStat 表示分区容量与 inode 使用快照。
type FSStat struct {
	TotalBytes uint64
	AvailBytes uint64
	TotalFiles uint64
	FreeFiles  uint64
}

// MemStat 表示系统内存快照。
type MemStat struct {
	TotalBytes     uint64
	AvailableBytes uint64
}

// ListeningPorts 表示当前本机正在监听的 TCP/UDP 端口集合。
type ListeningPorts struct {
	TCP map[int]bool
	UDP map[int]bool
}

// Deps 汇总自检所需的只读快照与可注入系统依赖。
type Deps struct {
	AgentVersion      string
	ProtocolVersion   int
	HasMasterClock    bool
	MasterClockOffset time.Duration // local - master
	ManagerSnap       manager.DiagSnapshot
	TotalTimeout      time.Duration
	ItemTimeout       time.Duration

	Now                func() time.Time
	GetEUID            func() int
	CollectSysInfo     func() wire.SysInfo
	StatFS             func(path string) (FSStat, error)
	ReadMem            func() (MemStat, error)
	ListListeningPorts func() (ListeningPorts, error)
	ReadFile           func(path string) ([]byte, error)
	RunCmd             func(ctx context.Context, name string, args ...string) ([]byte, error)
	CanAuditUIDExec    func(binPath string) bool
	CheckSafeRootDir   func(dir string) error
}

func (d Deps) withDefaults() Deps {
	if d.TotalTimeout <= 0 {
		d.TotalTimeout = DefaultTotalTimeout
	}
	if d.ItemTimeout <= 0 {
		d.ItemTimeout = DefaultItemTimeout
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.GetEUID == nil {
		d.GetEUID = os.Geteuid
	}
	if d.CollectSysInfo == nil {
		d.CollectSysInfo = sysinfo.Collect
	}
	if d.StatFS == nil {
		d.StatFS = defaultStatFS
	}
	if d.ReadMem == nil {
		d.ReadMem = defaultReadMem
	}
	if d.ListListeningPorts == nil {
		d.ListListeningPorts = defaultListListeningPorts
	}
	if d.ReadFile == nil {
		d.ReadFile = os.ReadFile
	}
	if d.RunCmd == nil {
		d.RunCmd = defaultRunCmd
	}
	if d.CanAuditUIDExec == nil {
		d.CanAuditUIDExec = snell.CanAuditUIDExec
	}
	if d.CheckSafeRootDir == nil {
		d.CheckSafeRootDir = snell.CheckSafeRootDirReadOnly
	}
	return d
}

func defaultRunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

type checkSpec struct {
	id       string
	category string
	name     string
	fn       func(ctx context.Context, d Deps) wire.DiagItem
}

// Run 按请求执行节点只读自检。
func Run(ctx context.Context, req wire.DiagRun, deps Deps) wire.DiagRunResp {
	d := deps.withDefaults()
	totalCtx, totalCancel := context.WithTimeout(ctx, d.TotalTimeout)
	defer totalCancel()

	specs := buildCheckSpecs(d)
	filter := make(map[string]bool, len(req.Checks))
	for _, c := range req.Checks {
		c = strings.TrimSpace(c)
		if c != "" {
			filter[c] = true
		}
	}

	items := make([]wire.DiagItem, 0, len(specs))
	for _, sp := range specs {
		if len(filter) > 0 && !filter[sp.id] && !filter[sp.category] {
			continue
		}
		if totalCtx.Err() != nil {
			items = append(items, wire.DiagItem{
				ID:       sp.id,
				Category: sp.category,
				Name:     sp.name,
				Status:   wire.DiagStatusSkip,
				Detail:   "整体自检超时（>20s），已跳过该项",
				Hint:     "节点负载较高或磁盘/命令响应缓慢，请稍后重试并排查系统负载",
			})
			continue
		}
		items = append(items, runCheckSafely(totalCtx, d.ItemTimeout, sp, d))
	}

	return wire.DiagRunResp{Items: items}
}

func runCheckSafely(parentCtx context.Context, timeout time.Duration, sp checkSpec, d Deps) wire.DiagItem {
	start := time.Now()
	itemCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	ch := make(chan wire.DiagItem, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- wire.DiagItem{
					ID:       sp.id,
					Category: sp.category,
					Name:     sp.name,
					Status:   wire.DiagStatusFail,
					Detail:   fmt.Sprintf("检查项发生内部异常：%v", r),
					Hint:     "请查看 Agent 日志并反馈该检查项的异常信息",
				}
			}
		}()
		it := sp.fn(itemCtx, d)
		if it.ID == "" {
			it.ID = sp.id
		}
		if it.Category == "" {
			it.Category = sp.category
		}
		if it.Name == "" {
			it.Name = sp.name
		}
		ch <- it
	}()

	var res wire.DiagItem
	select {
	case res = <-ch:
	case <-itemCtx.Done():
		res = wire.DiagItem{
			ID:       sp.id,
			Category: sp.category,
			Name:     sp.name,
			Status:   wire.DiagStatusFail,
			Detail:   fmt.Sprintf("检查超时（>%s）", timeout),
			Hint:     "请检查节点系统负载、磁盘 I/O 或 nftables 是否卡顿",
		}
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func buildCheckSpecs(d Deps) []checkSpec {
	specs := []checkSpec{
		{id: "env.agent_version", category: "env", name: "Agent 版本", fn: checkAgentVersion},
		{id: "env.uid", category: "env", name: "运行用户权限", fn: checkUID},
		{id: "env.os_kernel", category: "env", name: "系统与内核", fn: checkOSKernel},
		{id: "env.clock_skew", category: "env", name: "与主控时钟差", fn: checkClockSkew},

		{id: "resource.disk", category: "resource", name: "数据目录磁盘与 inode", fn: checkDisk},
		{id: "resource.memory", category: "resource", name: "系统内存", fn: checkMemory},

		{id: "inbound.ports", category: "inbound", name: "入站端口监听", fn: checkInboundPorts},
		{id: "inbound.processes", category: "inbound", name: "内核与子进程状态", fn: checkInboundProcesses},
	}

	if d.ManagerSnap.IPBlockActiveCount > 0 || len(d.ManagerSnap.SnellDiag.ManagedProcs) > 0 {
		specs = append(specs, checkSpec{id: "ipblock.nft", category: "inbound", name: "来源 IP 屏蔽（nftables）", fn: checkIPBlockNFT})
	}

	if d.ManagerSnap.SnellDiag.HasAuditInbound {
		specs = append(specs,
			checkSpec{id: "snell_audit.nft", category: "snell_audit", name: "Snell 审计 nftables 表", fn: checkSnellAuditNFT},
			checkSpec{id: "snell_audit.sysctl", category: "snell_audit", name: "conntrack sysctl 参数", fn: checkSnellAuditSysctl},
			checkSpec{id: "snell_audit.binary", category: "snell_audit", name: "Snell 二进制可执行权限", fn: checkSnellAuditBinary},
			checkSpec{id: "snell_audit.workdir", category: "snell_audit", name: "审计工作目录安全", fn: checkSnellAuditWorkDir},
			checkSpec{id: "snell_audit.orphans", category: "snell_audit", name: "孤儿 Snell 进程", fn: checkSnellAuditOrphans},
			checkSpec{id: "snell_audit.today_log", category: "snell_audit", name: "当天访问日志文件", fn: checkSnellAuditTodayLog},
		)
	}

	specs = append(specs,
		checkSpec{id: "accesslog.status", category: "accesslog", name: "访问日志目录", fn: checkAccessLogStatus},
		checkSpec{id: "geodata.files", category: "geodata", name: "GeoData 数据文件", fn: checkGeoData},
		checkSpec{id: "cert.expiry", category: "cert", name: "入站证书到期时间", fn: checkCertExpiry},
	)
	return specs
}
