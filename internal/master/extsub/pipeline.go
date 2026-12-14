package extsub

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

// ApplyPipeline 按固定顺序对单来源解析出的节点执行处理流水线：
// 1. include_regex / exclude_regex（RE2）
// 2. rename_rules
// 3. prefix / suffix
// 4. udp_override
// 5. 按来源去重（type + server + port + 关键凭据哈希）
func ApplyPipeline(nodes []subscription.Node, opts Options) ([]subscription.Node, error) {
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

	for _, n := range nodes {
		name := strings.TrimSpace(n.Name)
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

		// 2. rename_rules
		for _, rr := range renames {
			name = rr.re.ReplaceAllString(name, rr.repl)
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
		n.Name = name
		n.Source = subscription.SourceExternal
		if n.Entry == "" {
			n.Entry = subscription.EntryDirect
		}

		// 4. udp_override
		if opts.UDPOverride != nil {
			n.UDP = *opts.UDPOverride
		}

		// 5. dedupe
		if opts.Dedupe {
			key := dedupeKey(n)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
		}

		out = append(out, n)
	}
	return out, nil
}

func dedupeKey(n subscription.Node) string {
	h := sha256.New()
	write := func(s string) {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	write(n.UUID)
	write(n.Username)
	write(n.Password)
	write(n.Method)
	write(n.ServerKey)
	write(n.UserKey)
	write(n.SnellPSK)
	write(n.Transport)
	write(n.WSPath)
	write(n.WSHost)
	write(n.GRPCServiceName)
	write(n.XHTTPPath)
	write(n.Security)
	write(n.SNI)
	write(n.PublicKey)
	write(n.ShortID)
	write(n.ObfsPassword)
	credHash := hex.EncodeToString(h.Sum(nil))[:16]
	return strings.ToLower(n.Protocol) + "|" + strings.ToLower(strings.TrimSpace(n.Server)) + "|" + strconv.Itoa(n.Port) + "|" + credHash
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
