package extsub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

func truncateNodeName(name string) string {
	if utf8.RuneCountInString(name) <= MaxNodeNameLen {
		return name
	}
	r := []rune(name)
	return string(r[:MaxNodeNameLen])
}

// ApplyPipeline 按固定顺序对单来源解析出的节点执行处理流水线：
// 1. include_regex / exclude_regex（RE2）
// 2. rename_rules
// 3. prefix / suffix
// 4. udp_override
// 5. 按来源去重（type + server + port + 关键凭据哈希）
func ApplyPipeline(nodes []subscription.Node, opts Options) ([]subscription.Node, error) {
	return applyIndexed(nodes, opts, nil)
}

func applyIndexed(nodes []subscription.Node, opts Options, selected *[]int) ([]subscription.Node, error) {
	if err := ValidateOptions(opts); err != nil {
		return nil, err
	}
	var incRE, excRE *regexp.Regexp
	if opts.IncludeRegex != "" {
		incRE = regexp.MustCompile(opts.IncludeRegex)
	}
	if opts.ExcludeRegex != "" {
		excRE = regexp.MustCompile(opts.ExcludeRegex)
	}
	type compiledRename struct {
		re   *regexp.Regexp
		repl string
	}
	renames := make([]compiledRename, 0, len(opts.RenameRules))
	for _, r := range opts.RenameRules {
		renames = append(renames, compiledRename{
			re:   regexp.MustCompile(r.Pattern),
			repl: r.Replace,
		})
	}

	out := make([]subscription.Node, 0, len(nodes))
	seen := make(map[string]struct{}, len(nodes))

	var keys []string
	if len(opts.removed) > 0 {
		keys = nodeKeys(nodes)
	}
	for idx, n := range nodes {
		if len(keys) > 0 && opts.removed[keys[idx]] {
			continue
		}
		name := truncateNodeName(strings.TrimSpace(n.Name))
		if name == "" {
			name = fmt.Sprintf("%s:%d", n.Server, n.Port)
		}

		// 1. include / exclude
		if incRE != nil && !incRE.MatchString(name) {
			continue
		}
		if excRE != nil && excRE.MatchString(name) {
			continue
		}

		// 2. rename_rules（D07：每步重命名后立即限制名称长度，避免中间结果无限膨胀）
		for _, rr := range renames {
			name = truncateNodeName(rr.re.ReplaceAllString(name, rr.repl))
		}
		name = strings.TrimSpace(name)

		// 3. prefix / suffix
		if opts.Prefix != "" {
			name = opts.Prefix + name
		}
		if opts.Suffix != "" {
			name = name + opts.Suffix
		}
		name = strings.TrimSpace(name)
		if name == "" {
			name = fmt.Sprintf("%s:%d", n.Server, n.Port)
		}
		name = truncateNodeName(name)
		n.Name = name
		n.Source = subscription.SourceExternal
		if n.Entry == "" {
			n.Entry = subscription.EntryDirect
		}

		// 4. udp_override
		if opts.UDPOverride != nil {
			n.UDP = *opts.UDPOverride
			if n.Protocol == wire.ProtoSnell {
				n.SnellUDPOff = !n.UDP
			}
		}

		// 5. dedupe
		if opts.Dedupe {
			key := dedupeKey(n)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
		}

		if selected != nil {
			*selected = append(*selected, idx)
		}
		out = append(out, n)
	}
	return out, nil
}

// NodeFingerprint 返回基于规范化完整连接配置的 32 位十六进制稳定指纹（供 SUBORDER 跨刷新节点键使用）。
func NodeFingerprint(n subscription.Node) string {
	h := dedupeKey(n)
	if len(h) > 32 {
		return h[:32]
	}
	return h
}

// dedupeKey 对规范化后的完整连接配置计算 SHA-256 指纹，排除展示名称等非连接字段（C21）。
func dedupeKey(n subscription.Node) string {
	alpn := append([]string(nil), n.ALPN...)
	type canonicalConn struct {
		Protocol        string                      `json:"protocol"`
		Combo           subscription.ProtoCombo     `json:"combo"`
		Server          string                      `json:"server"`
		Port            int                         `json:"port"`
		UDP             bool                        `json:"udp"`
		UUID            string                      `json:"uuid,omitempty"`
		Username        string                      `json:"username,omitempty"`
		Password        string                      `json:"password,omitempty"`
		Method          string                      `json:"method,omitempty"`
		Plugin          string                      `json:"plugin,omitempty"`
		PluginOpts      string                      `json:"plugin_opts,omitempty"`
		ServerKey       string                      `json:"server_key,omitempty"`
		UserKey         string                      `json:"user_key,omitempty"`
		Transport       string                      `json:"transport,omitempty"`
		WSPath          string                      `json:"ws_path,omitempty"`
		WSHost          string                      `json:"ws_host,omitempty"`
		GRPCServiceName string                      `json:"grpc_service_name,omitempty"`
		XHTTPPath       string                      `json:"xhttp_path,omitempty"`
		XHTTPHost       string                      `json:"xhttp_host,omitempty"`
		XHTTPMode       string                      `json:"xhttp_mode,omitempty"`
		XHTTPExtra      string                      `json:"xhttp_extra,omitempty"`
		Security        string                      `json:"security,omitempty"`
		Flow            string                      `json:"flow,omitempty"`
		Encryption      string                      `json:"encryption,omitempty"`
		SNI             string                      `json:"sni,omitempty"`
		ALPN            []string                    `json:"alpn,omitempty"`
		Fingerprint     string                      `json:"fingerprint,omitempty"`
		PublicKey       string                      `json:"public_key,omitempty"`
		ShortID         string                      `json:"short_id,omitempty"`
		SpiderX         string                      `json:"spider_x,omitempty"`
		Insecure        bool                        `json:"insecure,omitempty"`
		Obfs            string                      `json:"obfs,omitempty"`
		ObfsPassword    string                      `json:"obfs_password,omitempty"`
		PortHopping     string                      `json:"port_hopping,omitempty"`
		UpMbps          int                         `json:"up_mbps,omitempty"`
		DownMbps        int                         `json:"down_mbps,omitempty"`
		SnellVersion    int                         `json:"snell_version,omitempty"`
		SnellObfs       string                      `json:"snell_obfs,omitempty"`
		SnellObfsHost   string                      `json:"snell_obfs_host,omitempty"`
		SnellMode       string                      `json:"snell_mode,omitempty"`
		SnellReuse      *bool                       `json:"snell_reuse,omitempty"`
		SnellPSK        string                      `json:"snell_psk,omitempty"`
		ShadowTLS       *subscription.ShadowTLSNode `json:"shadow_tls,omitempty"`
	}
	c := canonicalConn{
		Protocol:        strings.ToLower(strings.TrimSpace(n.Protocol)),
		Combo:           n.Combo,
		Server:          strings.ToLower(strings.TrimSpace(n.Server)),
		Port:            n.Port,
		UDP:             n.UDP,
		UUID:            n.UUID,
		Username:        n.Username,
		Password:        n.Password,
		Method:          strings.ToLower(strings.TrimSpace(n.Method)),
		Plugin:          strings.TrimSpace(n.Plugin),
		PluginOpts:      strings.TrimSpace(n.PluginOpts),
		ServerKey:       n.ServerKey,
		UserKey:         n.UserKey,
		Transport:       strings.ToLower(strings.TrimSpace(n.Transport)),
		WSPath:          n.WSPath,
		WSHost:          strings.ToLower(strings.TrimSpace(n.WSHost)),
		GRPCServiceName: n.GRPCServiceName,
		XHTTPPath:       n.XHTTPPath,
		XHTTPHost:       strings.ToLower(strings.TrimSpace(n.XHTTPHost)),
		XHTTPMode:       strings.ToLower(strings.TrimSpace(n.XHTTPMode)),
		XHTTPExtra:      n.XHTTPExtra,
		Security:        strings.ToLower(strings.TrimSpace(n.Security)),
		Flow:            n.Flow,
		Encryption:      n.Encryption,
		SNI:             strings.ToLower(strings.TrimSpace(n.SNI)),
		ALPN:            alpn,
		Fingerprint:     strings.ToLower(strings.TrimSpace(n.Fingerprint)),
		PublicKey:       n.PublicKey,
		ShortID:         n.ShortID,
		SpiderX:         n.SpiderX,
		Insecure:        n.Insecure,
		Obfs:            strings.ToLower(strings.TrimSpace(n.Obfs)),
		ObfsPassword:    n.ObfsPassword,
		PortHopping:     n.PortHopping,
		UpMbps:          n.UpMbps,
		DownMbps:        n.DownMbps,
		SnellVersion:    n.SnellVersion,
		SnellObfs:       strings.ToLower(strings.TrimSpace(n.SnellObfs)),
		SnellObfsHost:   strings.ToLower(strings.TrimSpace(n.SnellObfsHost)),
		SnellMode:       strings.ToLower(strings.TrimSpace(n.SnellMode)),
		SnellReuse:      n.SnellReuse,
		SnellPSK:        n.SnellPSK,
		ShadowTLS:       n.ShadowTLS,
	}
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// MergeExternalNodes 将外部节点按 position（before/after）与 ZProxy 节点合并，
// 受限于 maxExtNodes 上限，并对重名节点自动追加 " 2"、" 3" 去重（保留 ZProxy 节点原名优先）。
func MergeExternalNodes(zproxyNodes, extNodes []subscription.Node, position string, maxExtNodes int) []subscription.Node {
	if len(extNodes) == 0 {
		return zproxyNodes
	}
	if maxExtNodes > 0 && len(extNodes) > maxExtNodes {
		extNodes = extNodes[:maxExtNodes]
	}

	// 将信息节点（InfoOnly）始终保持在最末尾，不夹在 ZProxy 与外部节点之间
	realZ := make([]subscription.Node, 0, len(zproxyNodes))
	infoZ := make([]subscription.Node, 0)
	for _, n := range zproxyNodes {
		if n.InfoOnly {
			infoZ = append(infoZ, n)
		} else {
			realZ = append(realZ, n)
		}
	}

	// 先登记所有 ZProxy 节点名称，外部节点与 ZProxy 或其他外部来源重名时追加 " 2"、" 3"
	used := make(map[string]int, len(realZ)+len(extNodes))
	for _, n := range realZ {
		used[n.Name] = 1
	}

	dedupedExt := make([]subscription.Node, len(extNodes))
	for i, n := range extNodes {
		n.Source = subscription.SourceExternal
		base := strings.TrimSpace(n.Name)
		if base == "" {
			base = fmt.Sprintf("%s:%d", n.Server, n.Port)
		}
		if cnt, exists := used[base]; !exists {
			used[base] = 1
			n.Name = base
		} else {
			next := cnt + 1
			cand := fmt.Sprintf("%s %d", base, next)
			for used[cand] > 0 {
				next++
				cand = fmt.Sprintf("%s %d", base, next)
			}
			used[base] = next
			used[cand] = 1
			n.Name = cand
		}
		dedupedExt[i] = n
	}

	merged := make([]subscription.Node, 0, len(realZ)+len(dedupedExt)+len(infoZ))
	if position == store.ExtMergePositionBefore {
		merged = append(merged, dedupedExt...)
		merged = append(merged, realZ...)
	} else {
		merged = append(merged, realZ...)
		merged = append(merged, dedupedExt...)
	}
	merged = append(merged, infoZ...)
	return merged
}
