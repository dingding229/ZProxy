package bindlog

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// LookupIPFunc 解析域名为候选 IP 列表（默认使用 net.DefaultResolver.LookupNetIP）。
type LookupIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// DialTCPWithSource 在配置了本机 IPv4/IPv6 出口源地址时，按候选地址逐个拨号（B06）：
// - 域名多 A/AAAA 记录保留逐个容错，在总超时内为每个候选分配合理子超时；
// - 每个候选按其地址族绑定对应源地址，本地绑定失败按 local_ip 限流记录 WARN 且绝不回退到无绑定拨号；
// - 返回错误保留 local_ip 上下文。
func DialTCPWithSource(
	ctx context.Context,
	baseDialer net.Dialer,
	host string,
	port int,
	sendV4, sendV6 netip.Addr,
	lookup LookupIPFunc,
	warnMsg string,
	serverLabel string,
) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if !sendV4.IsValid() && !sendV6.IsValid() {
		return baseDialer.DialContext(ctx, "tcp", addr)
	}

	var candidates []netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && a.IsValid() {
		candidates = []netip.Addr{a.Unmap()}
	} else {
		if lookup == nil {
			lookup = net.DefaultResolver.LookupNetIP
		}
		ips, err := lookup(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		seen := make(map[netip.Addr]struct{}, len(ips))
		for _, ip := range ips {
			u := ip.Unmap()
			if !u.IsValid() {
				continue
			}
			if _, ok := seen[u]; ok {
				continue
			}
			seen[u] = struct{}{}
			candidates = append(candidates, u)
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("resolve %s: no IP", host)
		}
	}

	var lastErr error
	portStr := strconv.Itoa(port)
	for i, targetIP := range candidates {
		if cerr := ctx.Err(); cerr != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, cerr
		}

		attemptCtx := ctx
		var cancel context.CancelFunc
		remaining := len(candidates) - i
		if remaining > 1 {
			if dl, ok := ctx.Deadline(); ok {
				budget := time.Until(dl)
				if budget > 0 {
					slice := budget / time.Duration(remaining)
					if slice < 2*time.Second {
						slice = 2 * time.Second
					}
					if slice < budget {
						attemptCtx, cancel = context.WithTimeout(ctx, slice)
					}
				}
			}
		}

		d := baseDialer
		network := "tcp4"
		var bound netip.Addr
		if targetIP.Is4() {
			if sendV4.IsValid() {
				d.LocalAddr = &net.TCPAddr{IP: net.IP(sendV4.AsSlice())}
				bound = sendV4
			}
		} else {
			network = "tcp6"
			if sendV6.IsValid() {
				d.LocalAddr = &net.TCPAddr{IP: net.IP(sendV6.AsSlice())}
				bound = sendV6
			}
		}

		conn, err := d.DialContext(attemptCtx, network, net.JoinHostPort(targetIP.String(), portStr))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		if bound.IsValid() {
			WarnIfLocalBindError(warnMsg, bound.String(), err, "server", serverLabel, "candidate", targetIP.String())
			lastErr = fmt.Errorf("via local %s: %w", bound.String(), err)
		} else {
			lastErr = err
		}
	}
	return nil, lastErr
}
