package server

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"runtime"
	"runtime/metrics"
	"sort"
	"strings"
	"time"

	"zproxy/internal/buildinfo"
	"zproxy/internal/logx"
	"zproxy/internal/master/store"
	"zproxy/internal/watchdog"
)

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// readMemMetricsNoSTW 通过 runtime/metrics 读取内存指标，不触发 STW（避免与 CaptureAllStacks 产生双 STW）。
func readMemMetricsNoSTW() map[string]any {
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/metadata/mcache/inuse:bytes"},
		{Name: "/memory/classes/os-stacks:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
	}
	metrics.Read(samples)
	val := func(i int) uint64 {
		if samples[i].Value.Kind() == metrics.KindUint64 {
			return samples[i].Value.Uint64()
		}
		return 0
	}
	return map[string]any{
		"alloc_bytes":      val(0),
		"sys_bytes":        val(1),
		"heap_inuse_bytes": val(0) + val(4),
		"stack_inuse":      val(5),
		"num_gc":           val(6),
	}
}

const (
	diagnosticsMaxZipBytes = 20 << 20 // 20 MiB
	diagnosticsMaxLogLines = 5000
	diagnosticsMaxErrors   = 200
)

var diagnosticsSensitiveSettingSubstrings = []string{
	"pass", "secret", "token", "key", "psk", "webhook", "auth", "cookie", "uuid", "cert", "pem", "cred",
	"admin_path", "portal_path",
}

func isSensitiveSettingKey(k string) bool {
	if logx.IsSensitiveKey(k) {
		return true
	}
	lk := strings.ToLower(strings.TrimSpace(k))
	for _, sub := range diagnosticsSensitiveSettingSubstrings {
		if strings.Contains(lk, sub) {
			return true
		}
	}
	return false
}

var (
	// diagHistoricalPathRe 匹配历史日志或错误详情中残留的自定义管理/门户路径结构：
	// 既包含 /<任意前缀>/api/...，也包含 /<任意前缀>/{nodes,inbounds,settings,login,...} 等历史 SPA 页面路径（FIX107-B S01）。
	diagHistoricalPathRe = regexp.MustCompile(`(^|[\s"'=:(]|https?://[^/\s"'?&#]+)(/[A-Za-z0-9._~-]{1,64})(/api/(?:portal/)?|/(?:nodes|inbounds|forwards|routing|certificates|users|plans|conns|traffic|logs|settings|login|access-rules|probes|sub-nodes|config-history|portal)(?:/|[?#"'\s]|$))`)
)

func maskNetIPAddr(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	if addr.Is4In6() {
		v4 := addr.Unmap()
		if v4.IsLoopback() || v4.IsUnspecified() {
			return addr.String()
		}
		b := v4.As4()
		return fmt.Sprintf("::ffff:%d.%d.*.*", b[0], b[1])
	}
	if addr.IsLoopback() || addr.IsUnspecified() {
		return addr.String()
	}
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.*.*", b[0], b[1])
	}
	b := addr.As16()
	h0 := uint16(b[0])<<8 | uint16(b[1])
	h1 := uint16(b[2])<<8 | uint16(b[3])
	return fmt.Sprintf("%x:%x::*", h0, h1)
}

// redactIPToken 尝试将单个分词（裸 IP、IP:port、[IPv6]:port、CIDR、带 %zone 的 IPv6 或 URL 中的 IP 主机）脱敏为前缀（FIX107-S02）。
func redactIPToken(tok string) string {
	if tok == "" {
		return tok
	}
	// 处理 URL（如 http://[2001:db8::1]:8443/path 或 https://203.0.113.42:443/api）
	for _, scheme := range []string{"https://", "http://", "wss://", "ws://"} {
		if strings.HasPrefix(strings.ToLower(tok), scheme) {
			rest := tok[len(scheme):]
			slash := strings.IndexAny(rest, "/?#")
			hostPart := rest
			tail := ""
			if slash >= 0 {
				hostPart = rest[:slash]
				tail = rest[slash:]
			}
			// 跳过 userinfo@
			userPrefix := ""
			if at := strings.LastIndexByte(hostPart, '@'); at >= 0 {
				userPrefix = hostPart[:at+1]
				hostPart = hostPart[at+1:]
			}
			if masked := redactIPToken(hostPart); masked != hostPart {
				return tok[:len(scheme)] + userPrefix + masked + tail
			}
			return tok
		}
	}

	// 处理 Go net.OpError 中的 local->remote 形式（如 10.0.0.2:54321->203.0.113.42:443:）
	if arrow := strings.Index(tok, "->"); arrow > 0 && arrow+2 < len(tok) {
		left := redactIPToken(tok[:arrow])
		right := redactIPToken(tok[arrow+2:])
		if left != tok[:arrow] || right != tok[arrow+2:] {
			return left + "->" + right
		}
	}

	// 剥离尾部标点（包含网络错误文本中紧邻地址/端口的单个冒号及 `->` 被 `>` 分词后遗留的 `-`，如 "1.2.3.4:443:"、"10.0.0.2:54321-"，但保留压缩 IPv6 结尾 "::"）
	trimmed := tok
	trailing := ""
	for len(trimmed) > 0 {
		last := trimmed[len(trimmed)-1]
		if last == '.' || last == ',' || last == ';' || last == '!' || last == '?' || last == '-' {
			trailing = string(last) + trailing
			trimmed = trimmed[:len(trimmed)-1]
			continue
		}
		if last == ':' && !strings.HasSuffix(trimmed, "::") {
			trailing = ":" + trailing
			trimmed = trimmed[:len(trimmed)-1]
			continue
		}
		break
	}
	if trimmed == "" {
		return tok
	}

	// 1. 方括号形式：[ipv6]、[ipv6]:port、[ipv6%zone]:port、[ipv6]/cidr
	if strings.HasPrefix(trimmed, "[") {
		if closeIdx := strings.IndexByte(trimmed, ']'); closeIdx > 1 {
			inner := trimmed[1:closeIdx]
			rest := trimmed[closeIdx+1:]
			ipOnly := inner
			if pct := strings.IndexByte(ipOnly, '%'); pct >= 0 {
				ipOnly = ipOnly[:pct]
			}
			if addr, err := netip.ParseAddr(ipOnly); err == nil {
				return "[" + maskNetIPAddr(addr) + "]" + rest + trailing
			}
		}
	}

	// 2. CIDR 形式：ip/prefix 或 ip%zone/prefix
	if slash := strings.LastIndexByte(trimmed, '/'); slash > 0 && slash < len(trimmed)-1 {
		ipPart := trimmed[:slash]
		maskPart := trimmed[slash+1:]
		allDigits := len(maskPart) > 0 && len(maskPart) <= 3
		for i := 0; i < len(maskPart); i++ {
			if maskPart[i] < '0' || maskPart[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			ipOnly := ipPart
			if pct := strings.IndexByte(ipOnly, '%'); pct >= 0 {
				ipOnly = ipOnly[:pct]
			}
			if addr, err := netip.ParseAddr(ipOnly); err == nil {
				return maskNetIPAddr(addr) + "/" + maskPart + trailing
			}
		}
	}

	// 3. IPv4:port（恰好 1 个冒号）
	if strings.Count(trimmed, ":") == 1 {
		if ap, err := netip.ParseAddrPort(trimmed); err == nil {
			return fmt.Sprintf("%s:%d", maskNetIPAddr(ap.Addr()), ap.Port()) + trailing
		}
	}

	// 4. 裸 IPv4 / IPv6（含压缩写法 ::、2001:db8::、::ffff:1.2.3.4 及 %zone）
	ipOnly := trimmed
	if pct := strings.IndexByte(ipOnly, '%'); pct >= 0 {
		ipOnly = ipOnly[:pct]
	}
	if addr, err := netip.ParseAddr(ipOnly); err == nil {
		return maskNetIPAddr(addr) + trailing
	}

	return tok
}

func isIPTokenDelimiter(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '"', '\'', ',', ';', '(', ')', '{', '}', '<', '>', '=', '|':
		return true
	}
	return false
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// redactIPsInText 按完整地址分词并经 netip 校验，将文本中的完整 IPv4/IPv6（含压缩写法、方括号+端口、CIDR、zone）脱敏为前缀（DIAGFIX-E / FIX107-S02 / DIAGFIX2-C1）。
// 支持任意层数的反斜杠转义序列（如 \n、\\n、\u003e、\\u003e、\\\\u003e、\"、\\\" 等），
// 避免嵌套 JSON 字符串里的 `-\u003e` / `-\\u003e` 导致后续 IP:端口 粘连漏脱敏。
func redactIPsInText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	i := 0
	for i < n {
		if s[i] == '\\' {
			// 连续吃掉任意层数的反斜杠，再判断紧随其后的转义尾缀
			j := i
			for j < n && s[j] == '\\' {
				j++
			}
			if j+5 <= n && s[j] == 'u' &&
				isHexDigit(s[j+1]) && isHexDigit(s[j+2]) && isHexDigit(s[j+3]) && isHexDigit(s[j+4]) {
				b.WriteString(s[i : j+5])
				i = j + 5
				continue
			}
			if j < n {
				switch s[j] {
				case 'n', 'r', 't', '"', '/':
					b.WriteString(s[i : j+1])
					i = j + 1
					continue
				}
			}
			b.WriteString(s[i:j])
			i = j
			continue
		}
		if isIPTokenDelimiter(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		start := i
		for i < n && s[i] != '\\' && !isIPTokenDelimiter(s[i]) {
			i++
		}
		b.WriteString(redactIPToken(s[start:i]))
	}
	return b.String()
}

func extractDomainHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var host string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		host = u.Hostname()
	} else {
		if h, _, err := net.SplitHostPort(raw); err == nil {
			host = h
		} else {
			host = strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
		}
	}
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if host == "" || host == "localhost" {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	if !strings.Contains(host, ".") {
		return ""
	}
	return host
}

// collectDiagnosticsPanelHosts 汇总面板自有域名（PublicURL、请求 Host 与设置中的面板/订阅/门户主机名），
// 按长度降序去重，供 mode=redacted 脱敏为 <panel-host>（DIAGFIX2-C2）。
func collectDiagnosticsPanelHosts(publicURL, reqHost string, allSettings map[string]string) []string {
	seen := make(map[string]struct{})
	add := func(raw string) {
		if h := extractDomainHost(raw); h != "" {
			seen[h] = struct{}{}
		}
	}
	add(publicURL)
	add(reqHost)
	for k, v := range allSettings {
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "panel_url", "sub_url", "public_url", "master_url", "portal_url", "status_page_url", "site_url", "base_url":
			add(v)
		default:
			if strings.Contains(lk, "panel") || strings.Contains(lk, "sub_url") || strings.Contains(lk, "portal_url") || strings.Contains(lk, "master_url") {
				add(v)
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(seen))
	for h := range seen {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		if len(hosts[i]) != len(hosts[j]) {
			return len(hosts[i]) > len(hosts[j])
		}
		return hosts[i] < hosts[j]
	})
	return hosts
}

// redactPanelHosts 将文本中出现的面板自有主机名（大小写不敏感，含 wss://、https:// 等 URL 中）替换为 <panel-host>。
func redactPanelHosts(s string, hosts []string) string {
	if len(hosts) == 0 || s == "" {
		return s
	}
	for _, host := range hosts {
		re, err := regexp.Compile(`(?i)` + regexp.QuoteMeta(host))
		if err != nil {
			continue
		}
		s = re.ReplaceAllString(s, "<panel-host>")
	}
	return s
}

// redactDiagnosticsPaths 脱敏当前与历史自定义管理/门户路径（FIX107-S01）：
// 1. 替换当前配置的 admin_path / portal_path 为 /<admin> / /<portal>；
// 2. 对存量日志与错误详情中的历史路径（/<任意前缀>/api/...）按结构脱敏为 /<admin>/api/ 或 /<portal>/api/portal/。
func redactDiagnosticsPaths(s, adminPath, portalPath string) string {
	if adminPath != "" && adminPath != "/" {
		s = strings.ReplaceAll(s, adminPath, "/<admin>")
	}
	if portalPath != "" && portalPath != "/" && portalPath != adminPath {
		s = strings.ReplaceAll(s, portalPath, "/<portal>")
	}
	s = diagHistoricalPathRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := diagHistoricalPathRe.FindStringSubmatch(m)
		if len(sub) != 4 {
			return m
		}
		lead, seg, apiTail := sub[1], sub[2], sub[3]
		switch strings.ToLower(seg) {
		case "/<admin>", "/<portal>", "/api", "/sub", "/s", "/dl", "/status", "/assets":
			return m
		}
		placeholder := "/<admin>"
		lowerTail := strings.ToLower(apiTail)
		if strings.HasPrefix(lowerTail, "/api/portal/") || strings.HasPrefix(lowerTail, "/portal") {
			placeholder = "/<portal>"
		}
		return lead + placeholder + apiTail
	})
	return s
}

// handleDiagnosticsZip 流式打包主控诊断包（LOG1-F / DIAGFIX-E）：
// 需管理员会话、全局单并发、写审计、总大小 ≤20MB、全量脱敏。
// 支持查询参数 mode=redacted（默认，额外脱敏完整 IP 为前缀）与 mode=full（保留完整 IP，仍脱敏凭据与 admin_path）。
func (s *Server) handleDiagnosticsZip(w http.ResponseWriter, r *http.Request) {
	exportMode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mode")))
	if exportMode == "" {
		exportMode = "redacted"
	}
	if exportMode != "redacted" && exportMode != "full" {
		writeError(w, http.StatusBadRequest, "bad_request", "mode must be 'redacted' or 'full'")
		return
	}
	redactIPs := exportMode == "redacted"

	release, ok := acquireSem(s.diagSem)
	if !ok {
		writeError(w, http.StatusTooManyRequests, "diagnostics_busy", "another diagnostics export is already in progress")
		return
	}
	defer release()

	ctx := r.Context()

	// 先将问题库内存缓冲刷盘，确保诊断包包含最新问题
	if s.errCollector != nil {
		if ferr := s.errCollector.FlushNow(ctx); ferr != nil && ctx.Err() == nil {
			s.log.Warn("diagnostics zip flush error collector failed", "err", ferr)
		}
	}

	filename := fmt.Sprintf("zproxy-diagnostics-%s.zip", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	cw := &countingWriter{w: newDeadlineWriter(w, downloadWriteTimeout)}
	zw := zip.NewWriter(cw)
	var written int64

	adminPath := s.AdminPath()
	portalPath := s.PortalPath()

	var allSettings map[string]string
	var allSettingsErr error
	if s.store != nil {
		allSettings, allSettingsErr = s.store.GetAllSettings(ctx)
	}
	var publicURL string
	if s.cfg != nil {
		publicURL = s.cfg.PublicURL
	}
	var panelHosts []string
	if redactIPs {
		panelHosts = collectDiagnosticsPanelHosts(publicURL, r.Host, allSettings)
	}

	addRedacted := func(name string, content []byte) error {
		text := logx.RedactString(logx.StripURLSecrets(string(content)))
		text = redactDiagnosticsPaths(text, adminPath, portalPath)
		if redactIPs {
			text = redactPanelHosts(text, panelHosts)
			text = redactIPsInText(text)
		}
		redacted := []byte(text)
		// 为剩余文件预留空间，严格控制总大小 ≤20MB
		remain := int64(diagnosticsMaxZipBytes) - written - 4096
		if remain <= 0 {
			return nil
		}
		if int64(len(redacted)) > remain {
			redacted = redacted[:remain]
		}
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		n, err := fw.Write(redacted)
		written += int64(n)
		return err
	}

	addJSON := func(name string, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return addRedacted(name, b)
	}

	// 1. 版本 / 运行时间 / Go 运行时统计（使用 runtime/metrics 无 STW）
	uptimeSec := int64(0)
	if !s.startedAt.IsZero() {
		uptimeSec = int64(time.Since(s.startedAt).Seconds())
	}
	rtInfo := map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"version":      buildinfo.String(),
		"uptime_sec":   uptimeSec,
		"go_version":   runtime.Version(),
		"goos":         runtime.GOOS,
		"goarch":       runtime.GOARCH,
		"num_cpu":      runtime.NumCPU(),
		"goroutines":   runtime.NumGoroutine(),
		"mem":          readMemMetricsNoSTW(),
	}
	if s.errCollector != nil {
		rtInfo["error_collector"] = s.errCollector.Stats()
	}
	if err := addJSON("runtime.json", rtInfo); err != nil {
		s.log.Warn("diagnostics zip write runtime.json failed", "err", err)
		return
	}

	// 2. 全部协程堆栈（本接口唯一一次 STW）
	if err := addRedacted("goroutines.txt", []byte(watchdog.CaptureAllStacks())); err != nil {
		s.log.Warn("diagnostics zip write goroutines.txt failed", "err", err)
		return
	}

	// 3. 后台任务状态
	wd := s.watchdog
	if wd == nil {
		wd = watchdog.Default()
	}
	var tasks []watchdog.TaskStatus
	if wd != nil {
		tasks = wd.Snapshot()
	}
	if err := addJSON("tasks.json", tasks); err != nil {
		s.log.Warn("diagnostics zip write tasks.json failed", "err", err)
		return
	}

	// 4. 问题库最近 200 条
	if s.store != nil {
		errItems, total, err := s.store.ListErrorLogs(ctx, store.ErrorLogFilter{Limit: diagnosticsMaxErrors})
		if err != nil {
			_ = addJSON("error_logs.json", map[string]any{"error": err.Error()})
		} else {
			_ = addJSON("error_logs.json", map[string]any{"total": total, "items": errItems})
		}
	}

	// 5. 节点列表（在线、版本、revision/applied_rev、最近错误；不含令牌）
	if s.store != nil {
		nodes, err := s.store.ListNodes(ctx)
		if err != nil {
			_ = addJSON("nodes.json", map[string]any{"error": err.Error()})
		} else {
			type diagNode struct {
				ID           int64  `json:"id"`
				Name         string `json:"name"`
				Address      string `json:"address"`
				Enabled      bool   `json:"enabled"`
				Online       bool   `json:"online"`
				AgentVersion string `json:"agent_version"`
				Revision     int64  `json:"revision"`
				AppliedRev   int64  `json:"applied_rev"`
				LastSeenAt   int64  `json:"last_seen_at"`
				LastError    string `json:"last_error,omitempty"`
			}
			out := make([]diagNode, 0, len(nodes))
			for _, n := range nodes {
				dn := diagNode{
					ID:           n.ID,
					Name:         n.Name,
					Address:      n.Address,
					Enabled:      n.Enabled,
					AgentVersion: n.AgentVersion,
					Revision:     n.Revision,
					LastSeenAt:   n.LastSeenAt,
				}
				if s.hub != nil {
					if st, ok := s.hub.Status(n.ID); ok {
						dn.Online = st.Online
						if st.Heartbeat != nil {
							dn.AppliedRev = st.Heartbeat.Revision
						}
						if st.ConfigResult != nil && !st.ConfigResult.OK {
							if len(st.ConfigResult.Errors) > 0 {
								dn.LastError = st.ConfigResult.Errors[0].Tag + ": " + st.ConfigResult.Errors[0].Error
							}
						}
					}
				}
				out = append(out, dn)
			}
			_ = addJSON("nodes.json", out)
		}
	}

	// 6. SQLite quick_check、迁移版本与各表行数
	if s.store != nil {
		qc, migVer, counts, err := s.store.OpsRepository().SQLiteDiagnostics(ctx)
		diagDB := map[string]any{
			"quick_check":       qc,
			"migration_version": migVer,
			"table_counts":      counts,
		}
		if err != nil {
			diagDB["error"] = err.Error()
		}
		_ = addJSON("sqlite.json", diagDB)
	}

	// 7. 设置项（敏感值脱敏为 ***）
	if s.store != nil {
		if allSettingsErr != nil {
			_ = addJSON("settings.json", map[string]any{"error": allSettingsErr.Error()})
		} else {
			safe := make(map[string]string, len(allSettings))
			for k, v := range allSettings {
				if isSensitiveSettingKey(k) {
					safe[k] = "***"
				} else {
					safe[k] = logx.RedactString(v)
				}
			}
			_ = addJSON("settings.json", safe)
		}
	}

	// 8. 最近 5000 行主控日志（放最后，避免超大日志挤压元数据配额）
	// FA-B-M12：防御性替换日志中可能残留的非根 admin_path / portal_path，防止诊断包泄露隐藏入口路径。
	if logPath := s.masterLogFilePath(); logPath != "" {
		lines, _, err := readTailLines(logPath, 10<<20, diagnosticsMaxLogLines)
		if err != nil {
			s.log.Warn("diagnostics zip read master.log failed", "path", logPath, "err", err)
			_ = addRedacted("master.log", []byte("failed to read master.log: "+err.Error()+"\n"))
		} else if len(lines) > 0 {
			content := strings.Join(lines, "\n") + "\n"
			_ = addRedacted("master.log", []byte(content))
		}
	}

	if err := zw.Close(); err != nil {
		s.log.Warn("diagnostics zip close failed", "err", err)
		return
	}

	if s.store != nil {
		if expectedInst, ok := authDBInstanceIDFromContext(ctx); ok && expectedInst != "" {
			if curInst := s.store.CurrentDBInstanceID(); curInst != "" && curInst != expectedInst {
				s.log.Error("diagnostics export crossed database restore boundary",
					"request_id", RequestID(r),
					"actor", adminNameFromRequest(r),
					"auth_db_instance_id", expectedInst,
					"current_db_instance_id", curInst)
			}
		}
	}

	s.recordAudit(r, "system.diagnostics_export", "system", map[string]any{
		"size_bytes": cw.n,
		"mode":       exportMode,
	})
}
