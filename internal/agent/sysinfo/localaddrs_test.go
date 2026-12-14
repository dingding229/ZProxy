package sysinfo

import (
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestParseProcIfInet6Temporary(t *testing.T) {
	// 2001:db8::10 (permanent flags=80) vs 2001:db8::99 (temporary flags=01)
	proc := strings.Join([]string{
		"20010db8000000000000000000000010 02 40 00 80 eth0",
		"20010db8000000000000000000000099 02 40 00 01 eth0",
		"fe800000000000000000000000000001 02 40 20 80 eth0",
	}, "\n")
	temp := ParseProcIfInet6Temporary(strings.NewReader(proc))
	if temp[netip.MustParseAddr("2001:db8::10")] {
		t.Fatalf("permanent address should not be marked temporary")
	}
	if !temp[netip.MustParseAddr("2001:db8::99")] {
		t.Fatalf("expected temporary address 2001:db8::99 to be detected")
	}
}

func TestCollectLocalAddrsWithFiltering(t *testing.T) {
	tempV6 := map[netip.Addr]bool{
		netip.MustParseAddr("2001:db8::99"): true,
	}
	ifaces := []NetInterface{
		{
			Name:  "lo",
			Flags: net.FlagUp | net.FlagLoopback,
			Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
		},
		{
			Name:  "docker0",
			Flags: net.FlagUp,
			Addrs: []netip.Addr{netip.MustParseAddr("172.17.0.1")},
		},
		{
			Name:  "veth1234abcd",
			Flags: net.FlagUp,
			Addrs: []netip.Addr{netip.MustParseAddr("10.244.0.1")},
		},
		{
			Name:  "br-99887766",
			Flags: net.FlagUp,
			Addrs: []netip.Addr{netip.MustParseAddr("172.18.0.1")},
		},
		{
			Name:  "eth1",
			Flags: 0, // down
			Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.5")},
		},
		{
			Name:  "eth0",
			Flags: net.FlagUp,
			Addrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.5"),        // private v4
				netip.MustParseAddr("100.64.1.2"),      // cgnat -> private v4
				netip.MustParseAddr("203.0.113.10"),    // public v4
				netip.MustParseAddr("169.254.1.1"),     // link-local -> excluded
				netip.MustParseAddr("224.0.0.1"),       // multicast -> excluded
				netip.MustParseAddr("fe80::1"),         // link-local v6 -> excluded
				netip.MustParseAddr("fd00::5"),         // private ULA v6
				netip.MustParseAddr("2001:db8::10"),    // public v6
				netip.MustParseAddr("2001:db8::99"),    // temporary v6 -> excluded
				netip.MustParseAddr("::ffff:203.0.113.10"), // dup mapped v4 -> deduped
			},
		},
	}

	got := CollectLocalAddrsWith(ifaces, tempV6)
	want := []wire.LocalAddr{
		{IP: "203.0.113.10", Iface: "eth0", Family: "ipv4", Scope: "public"},
		{IP: "10.0.0.5", Iface: "eth0", Family: "ipv4", Scope: "private"},
		{IP: "100.64.1.2", Iface: "eth0", Family: "ipv4", Scope: "private"},
		{IP: "2001:db8::10", Iface: "eth0", Family: "ipv6", Scope: "public"},
		{IP: "fd00::5", Iface: "eth0", Family: "ipv6", Scope: "private"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CollectLocalAddrsWith mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}
