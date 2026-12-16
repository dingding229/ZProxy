package probe

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core/outbound/bindlog"
	"zproxy/internal/wire"
)

const (
	tcpDialMaxTargets        = 8
	tcpDialDefaultCount      = 3
	tcpDialMinCount          = 1
	tcpDialMaxCount          = 5
	tcpDialDefaultTimeoutMs  = 3000
	tcpDialMinTimeoutMs      = 200
	tcpDialMaxTimeoutMs      = 5000
	tcpDialDefaultTotalSec   = 15
	tcpDialMaxTotalSec       = 20
	tcpDialMaxConcurrency    = 4
	tcpDialAttemptIntervalMs = 80
)

var errTCPDialAddrFamilyMismatch = errors.New("tcp_dial: target address family mismatches send_through")

// RunTCPDial 执行 probe.run kind=tcp_dial：逐目标建立 TCP 连接后立即关闭（不发送任何数据），
// 返回成功/失败次数、最小/平均/最大延迟与错误分类。
func RunTCPDial(ctx context.Context, req wire.ProbeRun) wire.ProbeRunResp {
	resp := wire.ProbeRunResp{
		Kind:    wire.ProbeKindTCPDial,
		TCPDial: &wire.TCPDialResp{Results: []wire.TCPDialTargetResult{}},
	}

	var dreq wire.TCPDialReq
	if req.TCPDial != nil {
		dreq = *req.TCPDial
	} else if len(req.Targets) > 0 {
		dreq.Targets = req.Targets
	}

	targets := normalizeTCPDialTargets(dreq.Targets)
	if len(targets) == 0 {
		return resp
	}

	count := dreq.Count
	if count <= 0 {
		count = tcpDialDefaultCount
	}
	if count < tcpDialMinCount {
		count = tcpDialMinCount
	}
	if count > tcpDialMaxCount {
		count = tcpDialMaxCount
	}

	timeoutMs := dreq.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = tcpDialDefaultTimeoutMs
	}
	if timeoutMs < tcpDialMinTimeoutMs {
		timeoutMs = tcpDialMinTimeoutMs
	}
	if timeoutMs > tcpDialMaxTimeoutMs {
		timeoutMs = tcpDialMaxTimeoutMs
	}
	attemptTimeout := time.Duration(timeoutMs) * time.Millisecond

	totalSec := req.TimeoutSec
	if totalSec <= 0 {
		totalSec = tcpDialDefaultTotalSec
	}
	if totalSec > tcpDialMaxTotalSec {
		totalSec = tcpDialMaxTotalSec
	}
	totalCtx, totalCancel := context.WithTimeout(ctx, time.Duration(totalSec)*time.Second)
	defer totalCancel()

	var (
		srcAddr      netip.Addr
		hasSrc       bool
		srcParseErr  error
		rawSendThumb = strings.TrimSpace(dreq.SendThrough)
	)
	if rawSendThumb != "" {
		a, err := netip.ParseAddr(rawSendThumb)
		if err != nil {
			srcParseErr = fmt.Errorf("invalid send_through %q: %w", rawSendThumb, err)
		} else {
			srcAddr = a.Unmap()
			hasSrc = true
		}
	}

	results := make([]wire.TCPDialTargetResult, len(targets))
	sem := make(chan struct{}, tcpDialMaxConcurrency)
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, addr string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-totalCtx.Done():
				results[idx] = wire.TCPDialTargetResult{
					Addr:      addr,
					Failed:    count,
					Error:     classifyError(totalCtx.Err(), false),
					CheckedAt: time.Now().Unix(),
				}
				return
			}
			defer func() { <-sem }()

			results[idx] = probeSingleTCPTarget(totalCtx, addr, count, attemptTimeout, srcAddr, hasSrc, srcParseErr)
		}(i, target)
	}
	wg.Wait()

	resp.TCPDial.Results = results
	return resp
}

func normalizeTCPDialTargets(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, t := range raw {
		s := strings.TrimSpace(t)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
		if len(out) >= tcpDialMaxTargets {
			break
		}
	}
	return out
}

func probeSingleTCPTarget(
	ctx context.Context,
	addr string,
	count int,
	attemptTimeout time.Duration,
	srcAddr netip.Addr,
	hasSrc bool,
	srcParseErr error,
) wire.TCPDialTargetResult {
	res := wire.TCPDialTargetResult{
		Addr:      addr,
		CheckedAt: time.Now().Unix(),
	}
	if srcParseErr != nil {
		res.Failed = count
		res.Error = "connect"
		return res
	}

	var (
		minMs   float64
		maxMs   float64
		sumMs   float64
		lastErr string
	)
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			rem := count - i
			res.Failed += rem
			lastErr = classifyError(ctx.Err(), false)
			break
		}
		if i > 0 {
			timer := time.NewTimer(tcpDialAttemptIntervalMs * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				rem := count - i
				res.Failed += rem
				lastErr = classifyError(ctx.Err(), false)
				i = count
				continue
			case <-timer.C:
			}
		}

		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		dur, err := dialTCPOnce(attemptCtx, addr, srcAddr, hasSrc)
		cancel()
		res.CheckedAt = time.Now().Unix()

		if err == nil {
			ms := round2Ms(float64(dur.Microseconds()) / 1000.0)
			if res.Success == 0 || ms < minMs {
				minMs = ms
			}
			if res.Success == 0 || ms > maxMs {
				maxMs = ms
			}
			sumMs += ms
			res.Success++
		} else {
			res.Failed++
			lastErr = classifyError(err, false)
		}
	}

	if res.Success > 0 {
		mn := round2Ms(minMs)
		av := round2Ms(sumMs / float64(res.Success))
		mx := round2Ms(maxMs)
		res.MinMs = &mn
		res.AvgMs = &av
		res.MaxMs = &mx
	}
	if res.Failed > 0 {
		res.Error = lastErr
	}
	return res
}

func dialTCPOnce(ctx context.Context, target string, srcAddr netip.Addr, hasSrc bool) (time.Duration, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return 0, err
	}

	var ips []netip.Addr
	if a, perr := netip.ParseAddr(host); perr == nil {
		ips = []netip.Addr{a.Unmap()}
	} else {
		resolved, rerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if rerr != nil {
			return 0, rerr
		}
		if len(resolved) == 0 {
			return 0, errNoResolvedIP
		}
		ips = make([]netip.Addr, 0, len(resolved))
		for _, a := range resolved {
			ips = append(ips, a.Unmap())
		}
	}

	if !hasSrc {
		var lastErr error
		for _, ip := range ips {
			start := time.Now()
			var d net.Dialer
			conn, derr := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			elapsed := time.Since(start)
			if derr == nil {
				_ = conn.Close()
				return elapsed, nil
			}
			lastErr = derr
		}
		return 0, lastErr
	}

	// 与 forward/tcp.go 一致：指定源 IP 时严格按地址族匹配，且本机绑定失败时不回退默认网卡。
	want4 := srcAddr.Is4()
	matched := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.Is4() == want4 {
			matched = append(matched, ip)
		}
	}
	if len(matched) == 0 {
		return 0, fmt.Errorf("%w: local %s vs target %s", errTCPDialAddrFamilyMismatch, srcAddr.String(), target)
	}

	network := "tcp4"
	if srcAddr.Is6() {
		network = "tcp6"
	}
	localTCP := &net.TCPAddr{IP: net.IP(srcAddr.AsSlice())}
	var lastErr error
	for _, ip := range matched {
		start := time.Now()
		d := net.Dialer{LocalAddr: localTCP}
		conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		elapsed := time.Since(start)
		if derr == nil {
			_ = conn.Close()
			return elapsed, nil
		}
		lastErr = derr
		if bindlog.IsLocalBindError(derr) {
			break
		}
	}
	return 0, lastErr
}

func round2Ms(v float64) float64 {
	if v < 0 {
		v = 0
	}
	return math.Round(v*100) / 100
}
