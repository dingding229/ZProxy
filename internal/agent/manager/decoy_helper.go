package manager

import (
	"encoding/json"
	"fmt"
	"strings"

	"zproxy/internal/agent/decoy"
	"zproxy/internal/wire"
)

// prepareDecoyInbounds 扫描配置中的 Reality「偷自己」入站，同步本机回环诱饵站点，
// 并将对应入站的 Reality.Dest 重写为诱饵站点监听地址（127.0.0.1:<port>）。
func (m *Manager) prepareDecoyInbounds(inbounds []wire.InboundSpec) ([]wire.InboundSpec, []wire.InboundError) {
	if m.decoyMgr == nil {
		return inbounds, nil
	}

	type selfStealEntry struct {
		idx      int
		protocol string
		site     decoy.SiteConfig
	}
	var entries []selfStealEntry
	var sites []decoy.SiteConfig

	for i, spec := range inbounds {
		r := extractRealitySettings(spec.Protocol, spec.Settings)
		if r == nil {
			continue
		}
		if strings.TrimSpace(r.SelfCertPEM) == "" && strings.TrimSpace(r.SelfKeyPEM) == "" {
			continue
		}
		site := decoy.SiteConfig{
			CertPEM:     r.SelfCertPEM,
			KeyPEM:      r.SelfKeyPEM,
			ServerNames: r.ServerNames,
			Mode:        r.DecoyMode,
			StaticDir:   r.DecoyStaticDir,
			Upstream:    r.DecoyUpstream,
		}
		entries = append(entries, selfStealEntry{idx: i, protocol: spec.Protocol, site: site})
		sites = append(sites, site)
	}

	if len(entries) == 0 {
		// 无「偷自己」入站时立即关闭诱饵站点，释放端口与协程。
		m.decoyMgr.Close()
		return inbounds, nil
	}

	decoyAddr, err := m.decoyMgr.Sync(sites)
	if err != nil {
		var errs []wire.InboundError
		failedIdx := make(map[int]struct{}, len(entries))
		for _, e := range entries {
			failedIdx[e.idx] = struct{}{}
			errs = append(errs, wire.InboundError{
				Tag:   inbounds[e.idx].Tag,
				Error: fmt.Sprintf("start local decoy site: %v", err),
			})
		}
		filtered := make([]wire.InboundSpec, 0, len(inbounds)-len(failedIdx))
		for i, spec := range inbounds {
			if _, bad := failedIdx[i]; !bad {
				filtered = append(filtered, spec)
			}
		}
		return filtered, errs
	}

	out := make([]wire.InboundSpec, len(inbounds))
	copy(out, inbounds)
	for _, e := range entries {
		spec := out[e.idx]
		if rewritten, ok := rewriteRealityDest(spec.Protocol, spec.Settings, decoyAddr); ok {
			spec.Settings = rewritten
			out[e.idx] = spec
		}
	}
	return out, nil
}

func extractRealitySettings(protocol string, raw json.RawMessage) *wire.RealitySettings {
	if len(raw) == 0 {
		return nil
	}
	switch protocol {
	case wire.ProtoVLESS:
		var s wire.VLESSSettings
		if json.Unmarshal(raw, &s) == nil && s.Security.Type == "reality" {
			return s.Security.Reality
		}
	case wire.ProtoTrojan:
		var s wire.TrojanSettings
		if json.Unmarshal(raw, &s) == nil && s.Security.Type == "reality" {
			return s.Security.Reality
		}
	case wire.ProtoVMess:
		var s wire.VMessSettings
		if json.Unmarshal(raw, &s) == nil && s.Security.Type == "reality" {
			return s.Security.Reality
		}
	case wire.ProtoAnyTLS:
		var s wire.AnyTLSSettings
		if json.Unmarshal(raw, &s) == nil && s.Security == "reality" {
			return s.Reality
		}
	}
	return nil
}

func rewriteRealityDest(protocol string, raw json.RawMessage, decoyAddr string) (json.RawMessage, bool) {
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, false
	}
	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		sec, ok := top["security"].(map[string]any)
		if !ok {
			return nil, false
		}
		r, ok := sec["reality"].(map[string]any)
		if !ok {
			return nil, false
		}
		r["dest"] = decoyAddr
		sec["reality"] = r
		top["security"] = sec
	case wire.ProtoAnyTLS:
		r, ok := top["reality"].(map[string]any)
		if !ok {
			return nil, false
		}
		r["dest"] = decoyAddr
		top["reality"] = r
	default:
		return nil, false
	}
	b, err := json.Marshal(top)
	if err != nil {
		return nil, false
	}
	return b, true
}
