package subscription

import (
	"fmt"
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
	usedNames := make(map[string]int, len(nodes))
	uniqueName := func(raw string) string {
		base := sanitizeSurgeName(raw)
		if base == "" {
			base = "Node"
		}
		if usedNames[base] == 0 {
			usedNames[base] = 1
			return base
		}
		for i := usedNames[base] + 1; ; i++ {
			cand := fmt.Sprintf("%s %d", base, i)
			if usedNames[cand] == 0 {
				usedNames[base] = i
				usedNames[cand] = 1
				return cand
			}
		}
	}
	for _, n := range nodes {
		if n.InfoOnly {
			sName := uniqueName(n.Name)
			proxyLines = append(proxyLines, sName+" = ss, "+infoNodeServer+", 1, encrypt-method="+infoNodeMethod+", password="+infoNodePassword)
			allNames = append(allNames, sName)
			continue
		}
		fn, ok := surgeRenderers[n.Protocol]
		if !ok {
			continue
		}
		if line, ok := fn(sanitizeNodeForSurge(n)); ok && line != "" {
			line = strings.NewReplacer("\r", "", "\n", "").Replace(line)
			sName := uniqueName(n.Name)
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

// sanitizeSurgeValue 移除 Surge 配置值中会破坏 INI 行结构或注入新参数的换行与逗号。
func sanitizeSurgeValue(v string) string {
	return strings.NewReplacer("\r", "", "\n", "", ",", "").Replace(v)
}

func sanitizeNodeForSurge(n Node) Node {
	n.Server = sanitizeSurgeValue(n.Server)
	n.Method = sanitizeSurgeValue(n.Method)
	n.Password = sanitizeSurgeValue(n.Password)
	n.Username = sanitizeSurgeValue(n.Username)
	n.UUID = sanitizeSurgeValue(n.UUID)
	n.SNI = sanitizeSurgeValue(n.SNI)
	n.WSPath = sanitizeSurgeValue(n.WSPath)
	n.WSHost = sanitizeSurgeValue(n.WSHost)
	n.GRPCServiceName = sanitizeSurgeValue(n.GRPCServiceName)
	n.XHTTPPath = sanitizeSurgeValue(n.XHTTPPath)
	n.XHTTPHost = sanitizeSurgeValue(n.XHTTPHost)
	n.ShortID = sanitizeSurgeValue(n.ShortID)
	n.PublicKey = sanitizeSurgeValue(n.PublicKey)
	n.Flow = sanitizeSurgeValue(n.Flow)
	n.Encryption = sanitizeSurgeValue(n.Encryption)
	n.PinSHA256 = sanitizeSurgeValue(n.PinSHA256)
	n.Obfs = sanitizeSurgeValue(n.Obfs)
	n.ObfsPassword = sanitizeSurgeValue(n.ObfsPassword)
	n.SnellPSK = sanitizeSurgeValue(n.SnellPSK)
	n.SnellMode = sanitizeSurgeValue(n.SnellMode)
	n.SnellObfs = sanitizeSurgeValue(n.SnellObfs)
	if n.ShadowTLS != nil {
		cp := *n.ShadowTLS
		cp.SNI = sanitizeSurgeValue(cp.SNI)
		cp.Password = sanitizeSurgeValue(cp.Password)
		n.ShadowTLS = &cp
	}
	return n
}
