package subscription

import (
	"bytes"

	"gopkg.in/yaml.v3"

	"zproxy/internal/wire"
)

type clashRenderer func(target Target, n Node) (map[string]any, bool)

var clashRenderers = map[string]clashRenderer{
	wire.ProtoSocks5:      renderSocks5Clash,
	wire.ProtoSS2022:      renderSS2022Clash,
	wire.ProtoShadowsocks: renderShadowsocksClash,
	wire.ProtoVLESS:       renderVLESSClash,
	wire.ProtoTrojan:      renderTrojanClash,
	wire.ProtoVMess:       renderVMessClash,
	wire.ProtoAnyTLS:      renderAnyTLSClash,
	wire.ProtoHysteria2:   renderHysteria2Clash,
	wire.ProtoSnell:       renderSnellClash,
}

type clashConfig struct {
	Proxies     []map[string]any `yaml:"proxies"`
	ProxyGroups []map[string]any `yaml:"proxy-groups"`
	Rules       []string         `yaml:"rules"`
}

func renderClash(target Target, nodes []Node) string {
	proxies := make([]map[string]any, 0, len(nodes))
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		fn, ok := clashRenderers[n.Protocol]
		if !ok {
			continue
		}
		if item, ok := fn(target, n); ok && len(item) > 0 {
			proxies = append(proxies, item)
			names = append(names, n.Name)
		}
	}

	selectList := make([]string, 0, len(names)+2)
	if len(names) > 0 {
		selectList = append(selectList, "Auto")
		selectList = append(selectList, names...)
	} else {
		selectList = append(selectList, "DIRECT")
	}

	groups := []map[string]any{
		{
			"name":    "Proxy",
			"type":    "select",
			"proxies": selectList,
		},
	}
	if len(names) > 0 {
		groups = append(groups, map[string]any{
			"name":     "Auto",
			"type":     "url-test",
			"url":      "https://www.gstatic.com/generate_204",
			"interval": 300,
			"proxies":  names,
		})
	}

	cfg := clashConfig{
		Proxies:     proxies,
		ProxyGroups: groups,
		Rules:       []string{"MATCH,Proxy"},
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	_ = enc.Encode(cfg)
	_ = enc.Close()
	return buf.String()
}
