package server

import (
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// 编辑 Snell 等按用户分配端口的入站时，自身的 user_port 占用不应被当成冲突。
func TestCheckUsageOverlapExcludesOwnUserPorts(t *testing.T) {
	usage := &store.NodePorts{
		TCP: []store.PortAllocation{
			{Start: 30700, End: 30705, Kind: "inbound_range", Owner: "snell", ItemID: 9},
			{Start: 30700, End: 30700, Kind: "user_port", Owner: "snell user_port", ItemID: 9},
			{Start: 30800, End: 30800, Kind: "forward", Owner: "fwd", ItemID: 9},
		},
	}
	if err := checkUsageOverlap(usage, wire.ForwardNetTCP, 30700, 30705, 9, 0); err != nil {
		t.Fatalf("own ports reported as conflict: %v", err)
	}
	if err := checkUsageOverlap(usage, wire.ForwardNetTCP, 30700, 30705, 8, 0); err == nil {
		t.Fatal("other inbound's ports must conflict")
	}
	if err := checkUsageOverlap(usage, wire.ForwardNetTCP, 30800, 30800, 9, 0); err == nil {
		t.Fatal("forward with the same numeric id must not be excluded")
	}
}

func TestInboundLivePortSpecNetwork(t *testing.T) {
	cases := []struct {
		proto, settings, want string
	}{
		{wire.ProtoShadowsocks, `{}`, wire.ForwardNetTCP},
		{wire.ProtoShadowsocks, `{"udp":true}`, wire.ForwardNetTCPUDP},
		{wire.ProtoSocks5, `{"udp":true}`, wire.ForwardNetTCPUDP},
		{wire.ProtoSocks5, `{"udp":true,"udp_port":12001}`, wire.ForwardNetTCP},
		{wire.ProtoSS2022, `{"method":"2022-blake3-aes-128-gcm"}`, wire.ForwardNetTCP},
		{wire.ProtoHysteria2, `{}`, wire.ForwardNetUDP},
	}
	for _, c := range cases {
		if got := inboundLivePortSpec(c.proto, "::", 12000, c.settings).Network; got != c.want {
			t.Errorf("%s %s: network = %q, want %q", c.proto, c.settings, got, c.want)
		}
	}
}

// addrWarnings 去掉测试节点离线时必然出现的端口未确认提示，只保留地址相关提示。
func addrWarnings(warns []string) []string {
	var out []string
	for _, w := range warns {
		if strings.Contains(w, "未能确认端口是否被占用") {
			continue
		}
		out = append(out, w)
	}
	return out
}

func TestFormatUsageConflictUsesDisplayName(t *testing.T) {
	got := formatUsageConflict(store.PortAllocation{Start: 30101, End: 30201, Kind: "forward", Owner: "forward relay (id=11)", Name: "relay", ItemID: 11}, "tcp")
	if want := "30101–30201 已被转发「relay」占用（TCP）"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	got = formatUsageConflict(store.PortAllocation{Start: 443, End: 443, Kind: "inbound", Owner: "inbound tag-1 (id=1)", Name: "Demo HK", ItemID: 1}, "udp")
	if want := "443 已被入站「Demo HK」占用（UDP）"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
