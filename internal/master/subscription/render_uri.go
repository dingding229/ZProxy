package subscription

import (
	"encoding/base64"
	"net/url"
	"sort"
	"strings"

	"zproxy/internal/wire"
)

type uriRenderer func(target Target, n Node) (string, bool)

var uriRenderers = map[string]uriRenderer{
	wire.ProtoSocks5:      renderSocks5URI,
	ProtoHTTP:             renderHTTPURI,
	wire.ProtoSS2022:      renderSS2022URI,
	wire.ProtoShadowsocks: renderShadowsocksURI,
	wire.ProtoVLESS:       renderVLESSURI,
	wire.ProtoTrojan:      renderTrojanURI,
	wire.ProtoVMess:       renderVMessURI,
	wire.ProtoAnyTLS:      renderAnyTLSURI,
	wire.ProtoHysteria2:   renderHysteria2URI,
}

// RenderURILines 返回未 Base64 编码的逐行分享链接（便于测试与客户端校验）。
func RenderURILines(target Target, nodes []Node) []string {
	lines, _ := renderURILinesWithLinks(target, nodes)
	return lines
}

func renderURILinesWithLinks(target Target, nodes []Node) ([]string, []string) {
	lines := make([]string, 0, len(nodes))
	links := make([]string, len(nodes))
	for i, n := range nodes {
		if n.InfoOnly {
			cred := base64.RawURLEncoding.EncodeToString([]byte(infoNodeMethod + ":" + infoNodePassword))
			lines = append(lines, "ss://"+cred+"@"+infoNodeServer+":1#"+encodeFragment(n.Name))
			continue
		}
		fn, ok := uriRenderers[n.Protocol]
		if !ok {
			continue
		}
		if line, ok := fn(target, n); ok && line != "" {
			lines = append(lines, line)
			links[i] = line
		}
	}
	return lines, links
}

func renderURIWithLinks(target Target, nodes []Node) (string, []string) {
	lines, links := renderURILinesWithLinks(target, nodes)
	if len(lines) == 0 {
		return "", links
	}
	raw := strings.Join(lines, "\n")
	return base64.StdEncoding.EncodeToString([]byte(raw)), links
}

func renderURI(target Target, nodes []Node) string {
	content, _ := renderURIWithLinks(target, nodes)
	return content
}

// encodeFragment 对 URI 片段（# 后节点名称）进行安全百分比编码，保留可读空格为 %20。
func encodeFragment(name string) string {
	return url.PathEscape(name)
}

type queryParam struct {
	key string
	val string
}

// encodeQuerySorted 按键名排序编码查询参数，保证输出确定性。
func encodeQuerySorted(params []queryParam) string {
	filtered := make([]queryParam, 0, len(params))
	for _, p := range params {
		if p.key != "" && p.val != "" {
			filtered = append(filtered, p)
		}
	}
	if len(filtered) == 0 {
		return ""
	}
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].key < filtered[j].key
	})
	var b strings.Builder
	for i, p := range filtered {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(p.key))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(p.val))
	}
	return b.String()
}
