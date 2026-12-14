package sysinfo

import (
	"bufio"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

// NetInterface 描述一块网卡及其上的地址，便于在单元测试中注入假网卡数据。
type NetInterface struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Addr
}

const linuxIFAFTemporary = 0x01 // IFA_F_TEMPORARY in linux/if_addr.h

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	virtualIfPrefixes = []string{
		"docker",
		"veth",
		"br-",
		"cni",
		"flannel",
		"cali",
		"virbr",
		"podman",
		"lxcbr",
		"nerdctl",
		"kube-",
	}
)

// isExcludedInterface 判断网卡是否为应排除的容器/虚拟网桥或未启用/回环网卡。
func isExcludedInterface(name string, flags net.Flags) bool {
	if flags&net.FlagUp == 0 || flags&net.FlagLoopback != 0 {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "lo" {
		return true
	}
	for _, pfx := range virtualIfPrefixes {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

// classifyScope 判断合法单播地址的可见范围：private（含 RFC1918 / RFC4193 ULA / CGNAT）或 public。
func classifyScope(a netip.Addr) string {
	a = a.Unmap()
	if a.IsPrivate() {
		return "private"
	}
	if a.Is4() && prefixCGNAT.Contains(a) {
		return "private"
	}
	return "public"
}

// ParseProcIfInet6Temporary 解析 Linux /proc/net/if_inet6 内容，返回带有 IFA_F_TEMPORARY 标志的 IPv6 地址集合。
// 行格式：<32-hex-ip> <ifindex> <prefixlen> <scope> <flags-hex> <ifname>
func ParseProcIfInet6Temporary(r io.Reader) map[netip.Addr]bool {
	out := make(map[netip.Addr]bool)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || len(fields[0]) != 32 {
			continue
		}
		flagsVal, err := strconv.ParseUint(fields[4], 16, 32)
		if err != nil || flagsVal&linuxIFAFTemporary == 0 {
			continue
		}
		raw, err := hex.DecodeString(fields[0])
		if err != nil || len(raw) != 16 {
			continue
		}
		var b [16]byte
		copy(b[:], raw)
		addr := netip.AddrFrom16(b).Unmap()
		if addr.IsValid() && addr.Is6() {
			out[addr] = true
		}
	}
	return out
}

func readLinuxTemporaryIPv6() map[netip.Addr]bool {
	f, err := os.Open("/proc/net/if_inet6")
	if err != nil {
		return nil
	}
	defer f.Close()
	return ParseProcIfInet6Temporary(f)
}

// CollectLocalAddrsWith 从给定网卡列表与 IPv6 临时隐私地址集合中过滤并排序本机可用出口地址。
func CollectLocalAddrsWith(ifaces []NetInterface, tempV6 map[netip.Addr]bool) []wire.LocalAddr {
	seen := make(map[string]wire.LocalAddr)
	for _, iface := range ifaces {
		if isExcludedInterface(iface.Name, iface.Flags) {
			continue
		}
		for _, a := range iface.Addrs {
			if !a.IsValid() || a.Zone() != "" {
				continue
			}
			a = a.Unmap()
			if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
				continue
			}
			if a.Is6() && tempV6 != nil && tempV6[a] {
				continue
			}
			family := "ipv4"
			if a.Is6() {
				family = "ipv6"
			}
			ipStr := a.String()
			item := wire.LocalAddr{
				IP:     ipStr,
				Iface:  iface.Name,
				Family: family,
				Scope:  classifyScope(a),
			}
			if prev, exists := seen[ipStr]; !exists || item.Iface < prev.Iface {
				seen[ipStr] = item
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]wire.LocalAddr, 0, len(seen))
	for _, item := range seen {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family // ipv4 before ipv6
		}
		if out[i].Scope != out[j].Scope {
			return out[i].Scope > out[j].Scope // public before private
		}
		if out[i].Iface != out[j].Iface {
			return out[i].Iface < out[j].Iface
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// CollectLocalAddrs 采集当前宿主机的可用出口 IPv4/IPv6 地址列表。
func CollectLocalAddrs() []wire.LocalAddr {
	addrs, _ := CollectLocalAddrsResult()
	return addrs
}

// CollectLocalAddrsResult 采集当前宿主机可用出口地址，并返回是否采集成功（用于区分空快照与采集失败，B14）。
func CollectLocalAddrsResult() ([]wire.LocalAddr, bool) {
	netIfs, err := net.Interfaces()
	if err != nil {
		return nil, false
	}
	ifaces := make([]NetInterface, 0, len(netIfs))
	for _, nif := range netIfs {
		if isExcludedInterface(nif.Name, nif.Flags) {
			continue
		}
		rawAddrs, err := nif.Addrs()
		if err != nil {
			continue
		}
		parsed := make([]netip.Addr, 0, len(rawAddrs))
		for _, ra := range rawAddrs {
			var ip net.IP
			switch v := ra.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if a, ok := netip.AddrFromSlice(ip); ok {
				parsed = append(parsed, a.Unmap())
			}
		}
		if len(parsed) > 0 {
			ifaces = append(ifaces, NetInterface{
				Name:  nif.Name,
				Flags: nif.Flags,
				Addrs: parsed,
			})
		}
	}
	return CollectLocalAddrsWith(ifaces, readLinuxTemporaryIPv6()), true
}
