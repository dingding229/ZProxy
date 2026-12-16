package subscription

import (
	"bytes"
	"encoding/json"
	"strings"

	"gopkg.in/yaml.v3"

	"zproxy/internal/wire"
)

type clashRenderer func(target Target, n Node) (map[string]any, bool)

var clashRenderers = map[string]clashRenderer{
	wire.ProtoSocks5:      renderSocks5Clash,
	ProtoHTTP:             renderHTTPClash,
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

var clashReservedNames = map[string]bool{
	"proxy":       true,
	"auto":        true,
	"direct":      true,
	"reject":      true,
	"reject-drop": true,
	"pass":        true,
	"compatible":  true,
	"外部节点":        true,
}

func formatClashFlowLink(item map[string]any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(item); err != nil {
		return ""
	}
	return "- " + strings.TrimRight(buf.String(), "\r\n")
}

func renderClash(target Target, nodes []Node) string {
	content, _ := renderClashWithLinks(target, nodes)
	return content
}

func renderClashWithLinks(target Target, nodes []Node) (string, []string) {
	proxies := make([]map[string]any, 0, len(nodes))
	links := make([]string, len(nodes))
	realNames := make([]string, 0, len(nodes))
	allNames := make([]string, 0, len(nodes))
	externalNames := make([]string, 0)
	usedNames := make(map[string]bool, len(nodes))
	for i, n := range nodes {
		if n.InfoOnly {
			name := allocateUniqueTag(n.Name, "Node", " #", usedNames, clashReservedNames)
			proxies = append(proxies, map[string]any{
				"name":     name,
				"type":     "ss",
				"server":   infoNodeServer,
				"port":     infoNodePort,
				"cipher":   infoNodeMethod,
				"password": infoNodePassword,
			})
			allNames = append(allNames, name)
			continue
		}
		fn, ok := clashRenderers[n.Protocol]
		if !ok {
			continue
		}
		if item, ok := fn(target, n); ok && len(item) > 0 {
			name := allocateUniqueTag(n.Name, "Node", " #", usedNames, clashReservedNames)
			item["name"] = name
			proxies = append(proxies, item)
			links[i] = formatClashFlowLink(item)
			realNames = append(realNames, name)
			allNames = append(allNames, name)
			if n.Source == SourceExternal {
				externalNames = append(externalNames, name)
			}
		}
	}

	selectList := make([]string, 0, len(allNames)+3)
	if len(realNames) > 0 {
		selectList = append(selectList, "Auto")
		if len(externalNames) > 0 {
			selectList = append(selectList, "外部节点")
		}
		selectList = append(selectList, allNames...)
	} else {
		selectList = append(selectList, allNames...)
		selectList = append(selectList, "DIRECT")
	}

	groups := []map[string]any{
		{
			"name":    "Proxy",
			"type":    "select",
			"proxies": selectList,
		},
	}
	if len(realNames) > 0 {
		groups = append(groups, map[string]any{
			"name":     "Auto",
			"type":     "url-test",
			"url":      "https://www.gstatic.com/generate_204",
			"interval": 300,
			"proxies":  realNames,
		})
	}
	if len(externalNames) > 0 {
		groups = append(groups, map[string]any{
			"name":    "外部节点",
			"type":    "select",
			"proxies": externalNames,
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
	return buf.String(), links
}
