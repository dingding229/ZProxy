package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// DetectedProxy 描述主控自动识别到的可信反代网段（供前端展示）。
type DetectedProxy struct {
	CIDR   string `json:"cidr"`
	Source string `json:"source"` // "docker" | "cloudflare"
}

// CloudflareCIDRs 为 Cloudflare 官方公布的回源边缘 IPv4 / IPv6 网段。
// 来源：https://www.cloudflare.com/ips/ （核对日期：2026-12-08）
var CloudflareCIDRs = []string{
	// IPv4 (https://www.cloudflare.com/ips-v4)
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	// IPv6 (https://www.cloudflare.com/ips-v6)
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

var (
	defaultCloudflarePrefixes []netip.Prefix
	privateRanges             = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

func init() {
	defaultCloudflarePrefixes = make([]netip.Prefix, 0, len(CloudflareCIDRs))
	for _, s := range CloudflareCIDRs {
		defaultCloudflarePrefixes = append(defaultCloudflarePrefixes, netip.MustParsePrefix(s).Masked())
	}
}

// BuiltinCloudflarePrefixes 返回内置 Cloudflare 回源网段列表的副本。
func BuiltinCloudflarePrefixes() []netip.Prefix {
	return append([]netip.Prefix(nil), defaultCloudflarePrefixes...)
}

func isPrivateSubnetAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return false
	}
	for _, r := range privateRanges {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

// DetectPrivateInterfaceSubnets 从给定的网卡地址列表中提取所有非回环私有网段
// （仅限 10/8、172.16/12、192.168/16、fc00::/7），并去重排序返回。
// 作为纯函数暴露以便单元测试直接注入网卡地址列表。
func DetectPrivateInterfaceSubnets(addrs []net.Addr) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{})
	out := make([]netip.Prefix, 0, len(addrs))
	for _, raw := range addrs {
		ipnet, ok := raw.(*net.IPNet)
		if !ok || ipnet == nil || ipnet.IP == nil || ipnet.Mask == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !isPrivateSubnetAddr(addr) {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if ones <= 0 || ones > bits {
			continue
		}
		// 统一处理 IPv4-in-IPv6 掩码长度
		if addr.Is4() && bits == 128 && ones >= 96 {
			ones -= 96
		}
		if ones <= 0 || ones > addr.BitLen() {
			continue
		}
		pfx := netip.PrefixFrom(addr, ones).Masked()
		if _, dup := seen[pfx]; dup {
			continue
		}
		seen[pfx] = struct{}{}
		out = append(out, pfx)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].String() < out[j].String()
	})
	return out
}

func isRunningInContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if b, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		s := string(b)
		if strings.Contains(s, "docker") || strings.Contains(s, "containerd") || strings.Contains(s, "kubepods") {
			return true
		}
	}
	return false
}

func isDockerBridgeInterfaceName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	return n == "docker0" ||
		strings.HasPrefix(n, "docker") ||
		strings.HasPrefix(n, "br-") ||
		strings.HasPrefix(n, "podman") ||
		strings.HasPrefix(n, "cni") ||
		strings.HasPrefix(n, "veth")
}

// DetectLocalPrivateSubnets 枚举本机 Docker / 容器网桥的私有子网（不再纳入宿主机普通云 VPC 网卡）。
// 若当前进程本身运行在容器内，容器默认网卡（如 eth0）即容器网桥网段；若运行在宿主机，仅识别 docker0 / br-* / podman* / cni* 等容器网桥接口。
func DetectLocalPrivateSubnets() []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	inContainer := isRunningInContainer()
	var all []net.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !inContainer && !isDockerBridgeInterfaceName(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		all = append(all, addrs...)
	}
	return DetectPrivateInterfaceSubnets(all)
}

type trustedProxySnapshot struct {
	base              []netip.Prefix
	manual            []netip.Prefix
	autoEnabled       bool
	cloudflareEnabled bool
	autoDocker        []netip.Prefix
	cloudflare        []netip.Prefix
	effective         []netip.Prefix
}

type trustedProxyState struct {
	mu   sync.Mutex
	snap atomic.Pointer[trustedProxySnapshot]
}

func buildTrustedSnapshot(base, manual []netip.Prefix, autoEnabled, cloudflareEnabled bool, autoDocker, cloudflare []netip.Prefix) *trustedProxySnapshot {
	if len(cloudflare) == 0 {
		cloudflare = defaultCloudflarePrefixes
	}
	s := &trustedProxySnapshot{
		base:              append([]netip.Prefix(nil), base...),
		manual:            append([]netip.Prefix(nil), manual...),
		autoEnabled:       autoEnabled,
		cloudflareEnabled: cloudflareEnabled,
		autoDocker:        append([]netip.Prefix(nil), autoDocker...),
		cloudflare:        append([]netip.Prefix(nil), cloudflare...),
	}
	capHint := len(s.base) + len(s.manual)
	if autoEnabled {
		capHint += len(s.autoDocker)
	}
	if cloudflareEnabled {
		capHint += len(s.cloudflare)
	}
	seen := make(map[netip.Prefix]struct{}, capHint)
	eff := make([]netip.Prefix, 0, capHint)
	add := func(list []netip.Prefix) {
		for _, p := range list {
			p = p.Masked()
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			eff = append(eff, p)
		}
	}
	add(s.base)
	add(s.manual)
	if autoEnabled {
		add(s.autoDocker)
	}
	if cloudflareEnabled {
		add(s.cloudflare)
	}
	s.effective = eff
	return s
}

func parseCIDRList(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("config: trusted_proxies %q: %w", s, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
