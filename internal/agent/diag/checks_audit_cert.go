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

func checkIPBlockNFT(ctx context.Context, d Deps) wire.DiagItem {
	hasSnell := len(d.ManagerSnap.SnellDiag.ManagedProcs) > 0
	if d.ManagerSnap.IPBlockNFTChecked && !d.ManagerSnap.IPBlockNFTAvail {
		detail := fmt.Sprintf("nftables 不可用（%s）", truncateStr(d.ManagerSnap.IPBlockNFTErr, 140))
		hint := "内置入站与端口转发仍在用户态拦截，但 Snell 子进程依赖 nftables 才能屏蔽来源 IP；请安装 nftables 并赋予 CAP_NET_ADMIN 权限"
		if !hasSnell {
			hint = "当前内置入站与端口转发仍在用户态拦截，安装 nftables 可提升高并发拦截性能并支持 Snell 屏蔽"
		}
		return wire.DiagItem{
			Status: wire.DiagStatusWarn,
			Detail: detail,
			Hint:   hint,
		}
	}
	if d.ManagerSnap.IPBlockActiveCount == 0 {
		if _, err := d.RunCmd(ctx, "nft", "--version"); err != nil {
			if hasSnell {
				return wire.DiagItem{
					Status: wire.DiagStatusWarn,
					Detail: "节点未检测到可用的 nftables，Snell 入站将无法拦截来源 IP",
					Hint:   "请安装 nftables 并确保 Agent 具备 CAP_NET_ADMIN/root 权限",
				}
			}
			return wire.DiagItem{
				Status: wire.DiagStatusOK,
				Detail: "当前无生效屏蔽条目（nftables 未安装，内置入站将使用用户态拦截）",
			}
		}
		return wire.DiagItem{
			Status: wire.DiagStatusOK,
			Detail: "nftables 可用，当前无生效的来源 IP 屏蔽条目",
		}
	}
	return wire.DiagItem{
		Status: wire.DiagStatusOK,
		Detail: fmt.Sprintf("inet zproxy_ipblock 表已生效，当前 %d 条屏蔽规则", d.ManagerSnap.IPBlockActiveCount),
	}
}
