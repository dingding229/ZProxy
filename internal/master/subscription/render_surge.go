package subscription

import (
	"strings"

	"zproxy/internal/wire"
)

type surgeRenderer func(n Node) (string, bool)

var surgeRenderers = map[string]surgeRenderer{
	wire.ProtoSocks5:      renderSocks5Surge,
	wire.ProtoSS2022:      renderSS2022Surge,
	wire.ProtoShadowsocks: renderShadowsocksSurge,
	wire.ProtoVLESS:       renderVLESSSurge,
	wire.ProtoTrojan:      renderTrojanSurge,
	wire.ProtoVMess:       renderVMessSurge,
	wire.ProtoAnyTLS:      renderAnyTLSSurge,
	wire.ProtoHysteria2:   renderHysteria2Surge,
	wire.ProtoSnell:       renderSnellSurge,
}

func renderSurge(nodes []Node) string {
	var proxyLines []string
	var realNames []string
	var allNames []string
	for _, n := range nodes {
		if n.InfoOnly {
			sName := sanitizeSurgeName(n.Name)
			proxyLines = append(proxyLines, sName+" = ss, "+infoNodeServer+", 1, encrypt-method="+infoNodeMethod+", password="+infoNodePassword)
			allNames = append(allNames, sName)
			continue
		}
		fn, ok := surgeRenderers[n.Protocol]
		if !ok {
			continue
		}
		if line, ok := fn(n); ok && line != "" {
			sName := sanitizeSurgeName(n.Name)
			proxyLines = append(proxyLines, sName+" = "+line)
			realNames = append(realNames, sName)
			allNames = append(allNames, sName)
		}
	}

	var b strings.Builder
	b.WriteString("[Proxy]\n")
	for _, line := range proxyLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString("\n[Proxy Group]\n")
	if len(realNames) > 0 {
		b.WriteString("Proxy = select, Auto, ")
		b.WriteString(strings.Join(allNames, ", "))
		b.WriteByte('\n')
		b.WriteString("Auto = url-test, ")
		b.WriteString(strings.Join(realNames, ", "))
		b.WriteString(", url=https://www.gstatic.com/generate_204, interval=300\n")
	} else if len(allNames) > 0 {
		b.WriteString("Proxy = select, ")
		b.WriteString(strings.Join(allNames, ", "))
		b.WriteString(", DIRECT\n")
	} else {
		b.WriteString("Proxy = select, DIRECT\n")
	}
	return b.String()
}

// sanitizeSurgeName 移除 Surge 节点名中会破坏语法的逗号、等号和换行。
func sanitizeSurgeName(name string) string {
	r := strings.NewReplacer(",", " ", "=", " ", "\r", "", "\n", "")
	return strings.TrimSpace(r.Replace(name))
}
