package extsub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

const MaxRemovedNodes = 2000

// 在名称处理和 UDP 覆盖之前生成指纹，完全相同的配置按出现次序区分。
func nodeKeys(nodes []subscription.Node) []string {
	keys := make([]string, len(nodes))
	counts := map[string]int{}
	for i, n := range nodes {
		key := NodeFingerprint(n)
		counts[key]++
		keys[i] = key + ":" + strconv.Itoa(counts[key])
	}
	return keys
}

func RemovedKeys(src store.UserExtSource) []string {
	var keys []string
	if src.RemovedJSON != "" {
		_ = json.Unmarshal([]byte(src.RemovedJSON), &keys)
	}
	return keys
}

func sourceOptions(src store.UserExtSource) Options {
	opts := ParseOptionsJSON(src.OptionsJSON)
	// 手动来源的内容已经实际改写，不重复过滤。
	if src.Kind == store.ExtSourceKindURL {
		opts.removed = removedSet(src)
	}
	return opts
}
func removedSet(src store.UserExtSource) map[string]bool {
	m := map[string]bool{}
	for _, k := range RemovedKeys(src) {
		m[k] = true
	}
	return m
}

func changeRemoved(removed, visible map[string]bool, keys []string, restore bool) error {
	if len(keys) == 0 || len(keys) > MaxRemovedNodes {
		return fmt.Errorf("%w: 请选择 1 至 %d 个节点", ErrInvalidInput, MaxRemovedNodes)
	}
	for _, k := range keys {
		if restore {
			if !removed[k] {
				return ErrStaleConfigGen
			}
			delete(removed, k)
		} else {
			if !visible[k] || removed[k] {
				return ErrStaleConfigGen
			}
			removed[k] = true
		}
	}
	if len(removed) > MaxRemovedNodes {
		return fmt.Errorf("%w: 每个来源最多移除 %d 个节点，请先恢复部分节点", ErrInvalidInput, MaxRemovedNodes)
	}
	return nil
}

// ManageNodes 在与刷新相同的用户锁、worker 预算内读取或修改节点。keys 为 nil 时只预览。
func (s *Service) ManageNodes(ctx context.Context, userID, id int64, keys []string, restore bool) ([]PreviewNodeDTO, error) {
	release, err := s.acquireUserLock(ctx, userID)
	if err != nil {
		return nil, err
	}
	defer release()
	done, err := s.acquireWorkerSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	instance := s.store.CurrentDBInstanceID()
	src, err := s.store.GetUserExtSource(ctx, userID, id)
	if err != nil {
		return nil, err
	}
	cache, err := s.store.GetUserExtCache(ctx, id)
	if errors.Is(err, store.ErrNotFound) && keys == nil {
		return []PreviewNodeDTO{}, nil
	}
	if err != nil {
		return nil, err
	}
	if cache.ConfigGen != src.ConfigGen || cache.RawJSONEnc == "" {
		return nil, ErrStaleConfigGen
	}
	var raw ParsedBundle
	var original, plain string
	manual := src.Kind == store.ExtSourceKindManual
	if manual {
		original = src.ContentEnc
		if len(RemovedKeys(src)) > 0 {
			original, err = s.store.GetManualOriginal(ctx, src)
			if err != nil {
				return nil, err
			}
		}
		plain, err = s.DecryptString(original)
		if err != nil {
			return nil, err
		}
		parsed, err := parseContentContext(ctx, []byte(plain))
		if err != nil {
			return nil, err
		}
		raw = parsed.Bundle
	} else {
		text, err := s.DecryptString(cache.RawJSONEnc)
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(text), &raw); err != nil {
			return nil, err
		}
		normalizeCachedSnellNodes(raw.Nodes)
	}
	opts := ParseOptionsJSON(src.OptionsJSON)
	opts.removed = removedSet(src)
	ids := nodeKeys(raw.Nodes)
	var selected []int
	active, err := applyIndexed(raw.Nodes, opts, &selected)
	if err != nil {
		return nil, err
	}
	if keys == nil {
		rows := BuildPreviewDTOs(ParsedBundle{Nodes: active, Skipped: raw.Skipped})
		for i, pos := range selected {
			rows[i].Key = ids[pos]
		}
		for i, key := range ids {
			if !opts.removed[key] {
				continue
			}
			n := raw.Nodes[i]
			rows = append(rows, PreviewNodeDTO{Key: key, Removed: true, Name: n.Name, Type: n.Protocol, Server: n.Server, Port: n.Port, SupportedTargets: []string{}})
			delete(opts.removed, key)
		}
		// 上游已撤下的条目也可清理，避免占满排除额度。
		for _, key := range RemovedKeys(src) {
			if opts.removed[key] {
				rows = append(rows, PreviewNodeDTO{Key: key, Removed: true, Name: "上游已移除 · " + key[:min(len(key), 8)], SupportedTargets: []string{}})
			}
		}
		return rows, nil
	}
	visible := map[string]bool{}
	for _, pos := range selected {
		visible[ids[pos]] = true
	}
	if err := changeRemoved(opts.removed, visible, keys, restore); err != nil {
		return nil, err
	}
	saved := make([]string, 0, len(opts.removed))
	for key := range opts.removed {
		saved = append(saved, key)
	}
	sort.Strings(saved)
	encoded, err := json.Marshal(saved)
	if err != nil {
		return nil, err
	}
	src.RemovedJSON = string(encoded)
	if manual {
		drop := map[int]bool{}
		if len(raw.positions) != len(ids) {
			return nil, ErrStaleConfigGen
		}
		for i, k := range ids {
			if opts.removed[k] {
				drop[raw.positions[i]] = true
			}
		}
		if len(drop) != len(saved) {
			return nil, ErrStaleConfigGen
		}
		if len(drop) == 0 {
			original = ""
		} else {
			plain, err = trimManualContext(ctx, plain, drop, true)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil {
				return nil, fmt.Errorf("%w: 无法安全改写手动内容，请编辑来源", ErrInvalidInput)
			}
		}
		_, lim := s.LoadSettings(ctx)
		if len(plain) > lim.MaxBytes {
			return nil, fmt.Errorf("%w: 手动内容超过限制", ErrInvalidInput)
		}
		next, err := parseContentContext(ctx, []byte(plain))
		if err != nil {
			return nil, err
		}
		if len(next.Bundle.Nodes) != len(ids)-len(drop) || next.Status == ParseMalformed || next.Status == ParseUnrecognized {
			return nil, fmt.Errorf("%w: 修改后内容无法完整解析，请编辑来源", ErrInvalidInput)
		}
		j := 0
		for i, n := range raw.Nodes {
			if !drop[raw.positions[i]] {
				if NodeFingerprint(n) != NodeFingerprint(next.Bundle.Nodes[j]) {
					return nil, ErrStaleConfigGen
				}
				j++
			}
		}
		raw = next.Bundle
		opts.removed = nil
		src.ContentEnc, err = s.EncryptString(plain)
		if err != nil {
			return nil, err
		}
		cache.RawJSONEnc, err = s.encryptNodeBundle(raw)
		if err != nil {
			return nil, err
		}
	}
	active, err = ApplyPipeline(raw.Nodes, opts)
	if err != nil {
		return nil, err
	}
	src.NodeCount = len(active)
	src.SkippedCount = len(raw.Skipped)
	cache.ParsedJSONEnc, err = s.encryptNodeBundle(ParsedBundle{Nodes: active, Skipped: raw.Skipped})
	if err != nil {
		return nil, err
	}
	applied, err := s.store.SaveExtNodeEdit(ctx, instance, src, original, cache)
	if err != nil {
		return nil, err
	}
	if !applied {
		return nil, ErrStaleConfigGen
	}
	return nil, nil
}

func (s *Service) encryptNodeBundle(b ParsedBundle) (string, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	if len(raw) > MaxCacheJSONBytes {
		return "", fmt.Errorf("%w: 节点缓存体积超过上限", ErrInvalidInput)
	}
	return s.EncryptString(string(raw))
}

func withoutIndices[T any](items []T, drop map[int]bool) []T {
	out := items[:0]
	for i, v := range items {
		if !drop[i] {
			out = append(out, v)
		}
	}
	return out
}

// 使用解析器记录的数组下标或行号，保留未识别条目和非代理配置。
func trimManual(input string, drop map[int]bool, allowBase64 bool) (string, error) {
	return trimManualContext(context.Background(), input, drop, allowBase64)
}

func trimManualContext(ctx context.Context, input string, drop map[int]bool, allowBase64 bool) (string, error) {
	text := strings.TrimSpace(strings.TrimPrefix(input, "\ufeff"))
	switch {
	case strings.HasPrefix(text, "{"):
		var doc map[string]json.RawMessage
		var items []json.RawMessage
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return "", err
		}
		if err := json.Unmarshal(doc["outbounds"], &items); err != nil {
			return "", err
		}
		b, err := json.Marshal(withoutIndices(items, drop))
		if err != nil {
			return "", err
		}
		doc["outbounds"] = b
		b, err = json.Marshal(doc)
		return string(b), err
	case looksLikeClashYAML(text):
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			return "", err
		}
		seq := doc.Content[0]
		bare := seq.Kind == yaml.SequenceNode
		if !bare {
			for i := 0; i+1 < len(seq.Content); i += 2 {
				if seq.Content[i].Value == "proxies" {
					seq = seq.Content[i+1]
					break
				}
			}
		}
		if seq.Kind != yaml.SequenceNode {
			return "", ErrInvalidInput
		}
		seq.Content = withoutIndices(seq.Content, drop)
		if bare && len(seq.Content) == 0 {
			return "proxies: []\n", nil
		}
		b, err := yaml.Marshal(&doc)
		return string(b), err
	case allowBase64 && !hasSurgeProxySection(ctx, text) && !strings.Contains(text, "://") && !looksLikePlainProxyText(ctx, text) && ctx.Err() == nil:
		if decoded, ok := decodeBase64Flexible(text); ok && looksLikeSubPayload(ctx, decoded) {
			next, err := trimManualContext(ctx, decoded, drop, false)
			if err != nil {
				return "", err
			}
			if strings.TrimSpace(next) == "" {
				return "\n", nil
			}
			return base64.StdEncoding.EncodeToString([]byte(next)), nil
		}
	}
	var kept strings.Builder
	idx := 0
	for line := range strings.SplitSeq(text, "\n") {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !drop[idx] {
			kept.WriteString(line)
			kept.WriteByte('\n')
		}
		idx++
	}
	return kept.String(), nil
}
