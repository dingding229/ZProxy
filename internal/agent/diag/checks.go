package diag

import (
	"context"
	"fmt"
	"math"
	"strings"

	"zproxy/internal/wire"
)

func checkAgentVersion(_ context.Context, d Deps) wire.DiagItem {
	ver := strings.TrimSpace(d.AgentVersion)
	if ver == "" {
		ver = "unknown"
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("Agent %s（wire protocol v%d，当前配置 r%d）", ver, d.ProtocolVersion, d.ManagerSnap.Revision),
	}
}

func checkUID(_ context.Context, d Deps) wire.DiagItem {
	uid := d.GetEUID()
	if uid == 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusOK,
			Detail: "当前以 root (uid=0) 运行",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusWarn,
		Detail: fmt.Sprintf("当前以非 root 用户运行 (euid=%d)", uid),
		Hint:   "非 root 运行可能无法绑定 1024 以下端口或启用 nftables/Snell 审计，建议以 root 运行 systemd 服务",
	}
}

func checkOSKernel(_ context.Context, d Deps) wire.DiagItem {
	si := d.CollectSysInfo()
	osName := strings.TrimSpace(si.OS)
	if osName == "" {
		osName = "Linux"
	}
	kernel := strings.TrimSpace(si.Kernel)
	if kernel == "" {
		kernel = "-"
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("%s · 内核 %s · %s", osName, kernel, si.Arch),
	}
}

func checkClockSkew(_ context.Context, d Deps) wire.DiagItem {
	if !d.HasMasterClock {
		return wire.DiagItem{
			Status: wire.DiagStatusSkip,
			Detail: "尚未获取到主控时间基准",
		}
	}
	absSec := math.Abs(d.MasterClockOffset.Seconds())
	sign := "+"
	if d.MasterClockOffset < 0 {
		sign = "-"
	}
	detail := fmt.Sprintf("与主控时钟差 %s%.1f 秒", sign, absSec)
	switch {
	case absSec > 30:
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: detail,
			Hint:   "节点与主控时间偏差超过 30 秒，可能影响 TLS 证书校验与统计对齐，请启用 NTP 同步（如 timedatectl set-ntp true）",
		}
	case absSec > 5:
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: detail,
			Hint:   "节点与主控时钟略有偏差，建议检查 chrony / systemd-timesyncd 同步状态",
		}
	default:
		return wire.DiagItem{
			Status: wire.DiagStatusOK,
			Detail: detail,
		}
	}
}

func checkDisk(_ context.Context, d Deps) wire.DiagItem {
	dir := d.ManagerSnap.DataDir
	if dir == "" {
		dir = "/"
	}
	st, err := d.StatFS(dir)
	if err != nil {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: fmt.Sprintf("无法获取分区状态（%s）：%v", dir, err),
			Hint:   "请确认 Agent 数据目录存在且可访问",
		}
	}
	var freePct, inodeFreePct float64
	if st.TotalBytes > 0 {
		freePct = float64(st.AvailBytes) * 100 / float64(st.TotalBytes)
	}
	if st.TotalFiles > 0 {
		inodeFreePct = float64(st.FreeFiles) * 100 / float64(st.TotalFiles)
	}
	detail := fmt.Sprintf("%s 可用 %s / %s (%.1f%%)", dir, fmtBytes(st.AvailBytes), fmtBytes(st.TotalBytes), freePct)
	if st.TotalFiles > 0 {
		detail += fmt.Sprintf("；inode 可用 %d / %d (%.1f%%)", st.FreeFiles, st.TotalFiles, inodeFreePct)
	}
	const mb200 = 200 << 20
	const gb1 = 1 << 30
	switch {
	case (st.TotalBytes > 0 && (freePct < 5 || st.AvailBytes < mb200)) || (st.TotalFiles > 0 && inodeFreePct < 5):
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: detail,
			Hint:   "磁盘剩余空间或 inode 严重不足，请尽快清理访问日志、旧文件或扩容磁盘",
		}
	case (st.TotalBytes > 0 && (freePct < 15 || st.AvailBytes < gb1)) || (st.TotalFiles > 0 && inodeFreePct < 15):
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: detail,
			Hint:   "磁盘剩余空间或 inode 偏低，建议缩短访问日志保留天数或清理历史文件",
		}
	default:
		return wire.DiagItem{
			Status: wire.DiagStatusOK,
			Detail: detail,
		}
	}
}

func checkMemory(_ context.Context, d Deps) wire.DiagItem {
	ms, err := d.ReadMem()
	if err != nil || ms.TotalBytes == 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: fmt.Sprintf("无法读取系统内存信息：%v", err),
			Hint:   "请确认 /proc/meminfo 可读",
		}
	}
	availPct := float64(ms.AvailableBytes) * 100 / float64(ms.TotalBytes)
	detail := fmt.Sprintf("可用 %s / 总计 %s (%.1f%%)", fmtBytes(ms.AvailableBytes), fmtBytes(ms.TotalBytes), availPct)
	switch {
	case availPct < 5:
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: detail,
			Hint:   "可用内存低于 5%，存在 OOM 风险，请排查高内存进程或增加内存/Swap",
		}
	case availPct < 15:
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: detail,
			Hint:   "可用内存偏低（<15%），建议关注并发连接数与系统内存占用",
		}
	default:
		return wire.DiagItem{
			Status: wire.DiagStatusOK,
			Detail: detail,
		}
	}
}

func checkInboundPorts(_ context.Context, d Deps) wire.DiagItem {
	type expectedPort struct {
		tag   string
		port  int
		proto string // tcp | udp
	}
	var expected []expectedPort
	for _, ib := range d.ManagerSnap.Inbounds {
		if ib.Port <= 0 {
			continue
		}
		if ib.Protocol == wire.ProtoHysteria2 {
			expected = append(expected, expectedPort{tag: ib.Tag, port: ib.Port, proto: "udp"})
		} else {
			expected = append(expected, expectedPort{tag: ib.Tag, port: ib.Port, proto: "tcp"})
		}
	}
	for _, sp := range d.ManagerSnap.SnellDiag.ManagedProcs {
		if sp.Port > 0 {
			expected = append(expected, expectedPort{tag: fmt.Sprintf("%s(u%d)", sp.Tag, sp.UserID), port: sp.Port, proto: "tcp"})
		}
		if sp.InternalPort > 0 {
			expected = append(expected, expectedPort{tag: fmt.Sprintf("%s-inner(u%d)", sp.Tag, sp.UserID), port: sp.InternalPort, proto: "tcp"})
		}
	}
	if len(expected) == 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusSkip,
			Detail: "当前节点未配置活跃入站端口",
		}
	}

	lp, err := d.ListListeningPorts()
	if err != nil {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: fmt.Sprintf("读取监听端口失败：%v", err),
			Hint:   "请确认 /proc/net/tcp* 与 /proc/net/udp* 可读",
		}
	}

	var missing []string
	for _, ep := range expected {
		ok := false
		if ep.proto == "udp" {
			ok = lp.UDP[ep.port]
		} else {
			ok = lp.TCP[ep.port]
		}
		if !ok {
			missing = append(missing, fmt.Sprintf("%s:%d(%s)", ep.tag, ep.port, ep.proto))
		}
	}
	if len(missing) > 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: fmt.Sprintf("共 %d 个期望端口，其中 %d 个未在监听：%s", len(expected), len(missing), strings.Join(missing, ", ")),
			Hint:   "请检查端口是否被其他进程占用、查看 Agent 日志，或尝试「重新下发配置」",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("全部 %d 个入站端口均正常监听", len(expected)),
	}
}

func checkInboundProcesses(_ context.Context, d Deps) wire.DiagItem {
	snellProcs := d.ManagerSnap.SnellDiag.ManagedProcs
	deadSnell := 0
	var deadDesc []string
	for _, p := range snellProcs {
		if !p.Alive {
			deadSnell++
			deadDesc = append(deadDesc, fmt.Sprintf("%s(u%d,pid=%d)", p.Tag, p.UserID, p.PID))
		}
	}

	res := d.ManagerSnap.LastConfigResult
	if deadSnell > 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: fmt.Sprintf("Snell 子进程异常：%d/%d 未存活（%s）", deadSnell, len(snellProcs), strings.Join(deadDesc, ", ")),
			Hint:   "请查看 Agent 日志确认 snell-server 退出原因，或执行「重新下发配置」",
		}
	}
	if res != nil && !res.OK {
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: fmt.Sprintf("最近配置 r%d 应用失败（%d 条错误）", res.Revision, len(res.Errors)),
			Hint:   "请查看节点详情顶部的配置错误提示及 Agent 日志修复配置",
		}
	}
	if res != nil && len(res.Errors) > 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: fmt.Sprintf("内核与 %d 个 Snell 子进程均存活，但存在 %d 条运行告警", len(snellProcs), len(res.Errors)),
			Hint:   "请查看节点详情顶部的运行告警横幅排查降级或启动重试原因",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("内置内核正常（%d 个入站），Snell 子进程 %d/%d 存活", len(d.ManagerSnap.Inbounds), len(snellProcs), len(snellProcs)),
	}
}

func fmtBytes(b uint64) string {
	const (
		kb = 1024
		mb = kb * 1024
		gb = mb * 1024
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func truncateStr(s string, maxLen int) string {
	rs := []rune(s)
	if len(rs) <= maxLen {
		return s
	}
	return string(rs[:maxLen]) + "..."
}
