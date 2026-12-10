package diag

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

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

func checkSnellAuditNFT(ctx context.Context, d Deps) wire.DiagItem {
	out, err := d.RunCmd(ctx, "nft", "list", "table", "inet", "zproxy_audit")
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: fmt.Sprintf("inet zproxy_audit 表不存在或读取失败：%s", truncateStr(msg, 160)),
			Hint:   "请确认节点已安装 nftables 且 Agent 具有 CAP_NET_ADMIN/root 权限，然后重新下发配置",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: "inet zproxy_audit 表存在且规则已加载",
	}
}

func checkSnellAuditSysctl(_ context.Context, d Deps) wire.DiagItem {
	readVal := func(p string) string {
		b, err := d.ReadFile(p)
		if err != nil {
			return "不可读"
		}
		return strings.TrimSpace(string(b))
	}
	acct := readVal("/proc/sys/net/netfilter/nf_conntrack_acct")
	ts := readVal("/proc/sys/net/netfilter/nf_conntrack_timestamp")
	detail := fmt.Sprintf("nf_conntrack_acct=%s, nf_conntrack_timestamp=%s", acct, ts)
	if acct == "1" && ts == "1" {
		return wire.DiagItem{
			Status: wire.DiagStatusOK,
			Detail: detail,
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusWarn,
		Detail: detail,
		Hint:   "建议在节点开启 sysctl -w net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_timestamp=1 以获取精确字节与时长",
	}
}

func checkSnellAuditBinary(_ context.Context, d Deps) wire.DiagItem {
	seen := make(map[string]bool)
	var bins []string
	for _, p := range d.ManagerSnap.SnellDiag.ManagedProcs {
		if p.AuditEnabled && p.BinPath != "" && !seen[p.BinPath] {
			seen[p.BinPath] = true
			bins = append(bins, p.BinPath)
		}
	}
	if len(bins) == 0 {
		for _, p := range []string{d.ManagerSnap.SnellDiag.BinPaths.V6, d.ManagerSnap.SnellDiag.BinPaths.V5} {
			if p != "" && !seen[p] {
				seen[p] = true
				bins = append(bins, p)
			}
		}
	}
	sort.Strings(bins)
	var failed []string
	for _, b := range bins {
		if !d.CanAuditUIDExec(b) {
			failed = append(failed, b)
		}
	}
	if len(failed) > 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: fmt.Sprintf("以下 Snell 二进制对审计 UID 不可执行：%s", strings.Join(failed, ", ")),
			Hint:   "请确保二进制及所有上级目录对 other 具备 +x（文件具备 +rx），或重新下发配置以自动复制到安全审计目录",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("已检查 %d 个 Snell 二进制，均对审计 UID 可执行", len(bins)),
	}
}

func checkSnellAuditWorkDir(_ context.Context, d Deps) wire.DiagItem {
	workDir := d.ManagerSnap.SnellDiag.AuditWorkDir
	if err := d.CheckSafeRootDir(workDir); err != nil {
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: fmt.Sprintf("审计工作目录 %s 校验失败：%v", workDir, err),
			Hint:   "请确认该目录不是符号链接、属主为 root、权限为 0711 且所有父目录对 other 可穿越（+x）",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("审计工作目录 %s 安全校验通过", workDir),
	}
}

func checkSnellAuditOrphans(_ context.Context, d Deps) wire.DiagItem {
	orphans := d.ManagerSnap.SnellDiag.OrphanPIDs
	if len(orphans) == 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusOK,
			Detail: "未发现孤儿 Snell 进程",
		}
	}
	pids := make([]string, len(orphans))
	for i, pid := range orphans {
		pids[i] = strconv.Itoa(pid)
	}
	return wire.DiagItem{
		Status: wire.DiagStatusWarn,
		Detail: fmt.Sprintf("发现 %d 个未受管孤儿 Snell 进程（PID：%s）", len(orphans), strings.Join(pids, ", ")),
		Hint:   "孤儿进程可能占用端口并绕过审计，请重启 zproxy-agent 服务或手动终止上述残留 PID",
	}
}

func checkSnellAuditTodayLog(_ context.Context, d Deps) wire.DiagItem {
	dir := d.ManagerSnap.AccessLogDir
	if dir == "" {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: "未配置访问日志目录",
			Hint:   "请检查 Agent 配置项 access_log_dir 是否正确",
		}
	}
	todayName := fmt.Sprintf("access-%s.log", d.Now().Format("20060102"))
	path := filepath.Join(dir, todayName)
	fi, err := os.Stat(path)
	if err != nil {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: fmt.Sprintf("当天访问日志文件 %s 尚未生成", todayName),
			Hint:   "若刚开启审计且尚无代理连接属正常；若已有流量仍无文件，请检查审计告警与 Agent 日志",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("%s 存在（大小 %s，最近写入 %s）", todayName, fmtBytes(uint64(fi.Size())), fi.ModTime().Format("2006-01-02 15:04:05")),
	}
}

func checkAccessLogStatus(_ context.Context, d Deps) wire.DiagItem {
	dir := d.ManagerSnap.AccessLogDir
	keepDays := d.ManagerSnap.AccessLogKeepDays
	if keepDays <= 0 {
		keepDays = 7
	}
	if dir == "" {
		return wire.DiagItem{
			Status: wire.DiagStatusSkip,
			Detail: "未配置访问日志目录",
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return wire.DiagItem{
				Status: wire.DiagStatusOK,
				Detail: fmt.Sprintf("目录 %s 暂无日志文件（保留 %d 天）", dir, keepDays),
			}
		}
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: fmt.Sprintf("读取访问日志目录失败：%v", err),
			Hint:   "请检查访问日志目录权限",
		}
	}
	var totalBytes int64
	var fileCount int
	var latestMod time.Time
	for _, ent := range ents {
		if ent.IsDir() || !strings.HasPrefix(ent.Name(), "access-") || !strings.HasSuffix(ent.Name(), ".log") {
			continue
		}
		fi, ferr := ent.Info()
		if ferr != nil {
			continue
		}
		fileCount++
		totalBytes += fi.Size()
		if fi.ModTime().After(latestMod) {
			latestMod = fi.ModTime()
		}
	}
	latestStr := "无"
	if !latestMod.IsZero() {
		latestStr = latestMod.Format("2006-01-02 15:04:05")
	}
	detail := fmt.Sprintf("共 %d 个文件，占用 %s，保留 %d 天，最近写入：%s", fileCount, fmtBytes(uint64(totalBytes)), keepDays, latestStr)
	const gb2 = 2 << 30
	if totalBytes > gb2 {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: detail,
			Hint:   "访问日志目录占用超过 2 GiB，建议在系统设置中调小「访问日志保留天数」",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: detail,
	}
}

func checkGeoData(_ context.Context, d Deps) wire.DiagItem {
	spec := d.ManagerSnap.GeoDataSpec
	needGeo := spec != nil && (spec.GeoIP != nil || spec.GeoSite != nil)
	dir := d.ManagerSnap.GeoDataDir

	var found []string
	var missing []string

	checkKind := func(kind string, required bool) {
		if p := d.ManagerSnap.GeoFiles[kind]; p != "" {
			if fi, err := os.Stat(p); err == nil {
				found = append(found, fmt.Sprintf("%s(%s, 更新 %s)", kind, fmtBytes(uint64(fi.Size())), fi.ModTime().Format("2006-01-02 15:04")))
				return
			}
		}
		if dir != "" {
			if ents, err := os.ReadDir(dir); err == nil {
				for _, ent := range ents {
					if !ent.IsDir() && strings.HasPrefix(ent.Name(), kind+"-") && strings.HasSuffix(ent.Name(), ".dat") {
						if fi, ferr := ent.Info(); ferr == nil {
							found = append(found, fmt.Sprintf("%s(%s, 更新 %s)", kind, fmtBytes(uint64(fi.Size())), fi.ModTime().Format("2006-01-02 15:04")))
							return
						}
					}
				}
			}
		}
		if required {
			missing = append(missing, kind)
		}
	}

	checkKind("geoip", spec != nil && spec.GeoIP != nil)
	checkKind("geosite", spec != nil && spec.GeoSite != nil)

	if !needGeo && len(found) == 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusSkip,
			Detail: "当前节点未绑定需要 GeoData 的分流方案",
		}
	}
	if len(missing) > 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: fmt.Sprintf("缺少 GeoData 文件：%s（已就绪：%s）", strings.Join(missing, ", "), strings.Join(found, "; ")),
			Hint:   "Agent 会自动从主控下载 GeoData，请检查节点到主控的连通性或查看 Agent 日志",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: strings.Join(found, "；"),
	}
}

func extractInboundCertPEM(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var parsed struct {
		CertPEM string `json:"cert_pem"`
		TLS     *struct {
			CertPEM string `json:"cert_pem"`
		} `json:"tls"`
		Reality *struct {
			SelfCertPEM string `json:"self_cert_pem"`
		} `json:"reality"`
		Security json.RawMessage `json:"security"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return ""
	}
	if s := strings.TrimSpace(parsed.CertPEM); s != "" {
		return s
	}
	if parsed.TLS != nil {
		if s := strings.TrimSpace(parsed.TLS.CertPEM); s != "" {
			return s
		}
	}
	if parsed.Reality != nil {
		if s := strings.TrimSpace(parsed.Reality.SelfCertPEM); s != "" {
			return s
		}
	}
	secRaw := strings.TrimSpace(string(parsed.Security))
	if strings.HasPrefix(secRaw, "{") {
		var sec struct {
			CertPEM string `json:"cert_pem"`
			TLS     *struct {
				CertPEM string `json:"cert_pem"`
			} `json:"tls"`
			Reality *struct {
				SelfCertPEM string `json:"self_cert_pem"`
			} `json:"reality"`
		}
		if err := json.Unmarshal(parsed.Security, &sec); err == nil {
			if s := strings.TrimSpace(sec.CertPEM); s != "" {
				return s
			}
			if sec.TLS != nil {
				if s := strings.TrimSpace(sec.TLS.CertPEM); s != "" {
					return s
				}
			}
			if sec.Reality != nil {
				if s := strings.TrimSpace(sec.Reality.SelfCertPEM); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func checkCertExpiry(_ context.Context, d Deps) wire.DiagItem {
	now := d.Now()
	type certStatus struct {
		tag      string
		notAfter time.Time
		daysLeft int
	}
	var certs []certStatus
	var parseErrs []string

	for _, ib := range d.ManagerSnap.Inbounds {
		raw := extractInboundCertPEM(ib.Settings)
		if raw == "" {
			continue
		}
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			parseErrs = append(parseErrs, ib.Tag)
			continue
		}
		x509Cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			parseErrs = append(parseErrs, ib.Tag)
			continue
		}
		days := int(math.Floor(x509Cert.NotAfter.Sub(now).Hours() / 24))
		certs = append(certs, certStatus{tag: ib.Tag, notAfter: x509Cert.NotAfter, daysLeft: days})
	}

	if len(certs) == 0 && len(parseErrs) == 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusSkip,
			Detail: "当前节点无使用 TLS 证书的入站",
		}
	}
	if len(parseErrs) > 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: fmt.Sprintf("以下入站证书 PEM 解析失败：%s", strings.Join(parseErrs, ", ")),
			Hint:   "请在主控「证书管理」中检查并重新上传或续签对应证书",
		}
	}

	sort.Slice(certs, func(i, j int) bool { return certs[i].notAfter.Before(certs[j].notAfter) })
	soonest := certs[0]
	var expired []string
	var expiring []string
	for _, c := range certs {
		if now.After(c.notAfter) {
			expired = append(expired, fmt.Sprintf("%s(已过期)", c.tag))
		} else if c.daysLeft < 14 {
			expiring = append(expiring, fmt.Sprintf("%s(剩余%d天)", c.tag, c.daysLeft))
		}
	}
	if len(expired) > 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusFail,
			Detail: fmt.Sprintf("共 %d 张入站证书，存在已过期证书：%s", len(certs), strings.Join(expired, ", ")),
			Hint:   "请立即在主控「证书管理」中续签或替换过期证书，续签后会自动下发",
		}
	}
	if len(expiring) > 0 {
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: fmt.Sprintf("共 %d 张入站证书，即将到期：%s", len(certs), strings.Join(expiring, ", ")),
			Hint:   "建议尽快在主控「证书管理」中触发续签或更换证书",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("共 %d 张入站证书有效，最近到期：%s（剩余 %d 天，%s）", len(certs), soonest.tag, soonest.daysLeft, soonest.notAfter.Format("2006-01-02")),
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
