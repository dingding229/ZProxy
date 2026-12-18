//go:build linux

package snell

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	netlinkNetfilter        = 12
	nfnlGrpConntrackNew     = 1
	nfnlGrpConntrackUpdate  = 2
	nfnlGrpConntrackDestroy = 3
	conntrackSocketBufSize  = 8 * 1024 * 1024
)

type conntrackMonitor struct {
	log     *slog.Logger
	tracker *FlowTracker

	cancel context.CancelFunc
	done   chan struct{}
	fd     int

	mu          sync.Mutex
	warnings    []string
	acctEnabled bool
	tsEnabled   bool
	sysctlsDone bool
	enobufs     atomic.Uint64
}

var tryEnableSysctlFn = tryEnableSysctl

func tryEnableSysctl(path string) (bool, error) {
	if raw, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(raw)) == "1" {
		return true, nil
	}
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func readSysctlDurationSec(path string, def time.Duration) time.Duration {
	raw, err := os.ReadFile(path)
	if err != nil {
		return def
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || v <= 0 {
		return def
	}
	return time.Duration(v) * time.Second
}

func startConntrackMonitor(onComplete func(CompletedFlow), log *slog.Logger, sources *auditSources) (*conntrackMonitor, error) {
	if log == nil {
		log = slog.Default()
	}

	// 启动阶段先静默尝试开启 sysctl：若 nf_conntrack 模块尚未加载（/proc 项不存在），
	// 等 nft ct 规则装载完成后再由 EnsureSysctls 重试，仍失败才记录 WARN（B.4）。
	acctOK, _ := tryEnableSysctlFn("/proc/sys/net/netfilter/nf_conntrack_acct")
	tsOK, _ := tryEnableSysctlFn("/proc/sys/net/netfilter/nf_conntrack_timestamp")

	udpTO := readSysctlDurationSec("/proc/sys/net/netfilter/nf_conntrack_udp_timeout", 30*time.Second)
	udpStreamTO := readSysctlDurationSec("/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream", 120*time.Second)

	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return nil, fmt.Errorf("open NETLINK_NETFILTER socket: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, conntrackSocketBufSize); err != nil {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, conntrackSocketBufSize)
	}
	// 设置读超时，确保 Close() 取消 ctx 后阻塞在 Recvfrom 的循环能在 500ms 内退出，避免 Linux close(fd) 不唤醒阻塞 recvfrom 导致死锁。
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 500_000})
	groups := uint32((1 << (nfnlGrpConntrackNew - 1)) |
		(1 << (nfnlGrpConntrackUpdate - 1)) |
		(1 << (nfnlGrpConntrackDestroy - 1)))
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Groups: groups,
	}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("bind NETLINK_NETFILTER groups: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	m := &conntrackMonitor{
		log:         log,
		tracker:     NewFlowTracker(defaultMaxActiveFlows, udpTO, udpStreamTO, onComplete),
		cancel:      cancel,
		done:        make(chan struct{}),
		fd:          fd,
		acctEnabled: acctOK,
		tsEnabled:   tsOK,
	}
	go m.loop(ctx, sources)
	return m, nil
}

// EnsureSysctls 在 nft ct 规则装载后重试开启 nf_conntrack_acct / nf_conntrack_timestamp，
// 仅在重试后仍然失败时输出 WARN 并写入告警列表（避免模块未加载时的误报）。
func (m *conntrackMonitor) EnsureSysctls() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var warns []string
	if !m.acctEnabled {
		if ok, err := tryEnableSysctlFn("/proc/sys/net/netfilter/nf_conntrack_acct"); ok {
			m.acctEnabled = true
		} else {
			msg := fmt.Sprintf("snell audit: nf_conntrack_acct unavailable (%v); connection bytes will be 0", err)
			if !m.sysctlsDone {
				m.log.Warn(msg)
			}
			warns = append(warns, msg)
		}
	}
	if !m.tsEnabled {
		if ok, err := tryEnableSysctlFn("/proc/sys/net/netfilter/nf_conntrack_timestamp"); ok {
			m.tsEnabled = true
		} else {
			msg := fmt.Sprintf("snell audit: nf_conntrack_timestamp unavailable (%v); falling back to agent clock", err)
			if !m.sysctlsDone {
				m.log.Warn(msg)
			}
			warns = append(warns, msg)
		}
	}
	m.warnings = warns
	m.sysctlsDone = true
}

func (m *conntrackMonitor) Warnings() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.warnings...)
}

func (m *conntrackMonitor) Close() {
	if m == nil {
		return
	}
	m.cancel()
	<-m.done
}

func (m *conntrackMonitor) loop(ctx context.Context, sources *auditSources) {
	defer close(m.done)
	defer func() { _ = syscall.Close(m.fd) }()
	buf := make([]byte, 256*1024)
	var lastEvictLog time.Time
	var lastEvictCount uint64

	for {
		if ctx.Err() != nil {
			return
		}
		n, _, err := syscall.Recvfrom(m.fd, buf, 0)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			if errors.Is(err, syscall.ENOBUFS) {
				cnt := m.enobufs.Add(1)
				if cnt == 1 || cnt%100 == 0 {
					m.log.Warn("snell audit conntrack netlink ENOBUFS (events dropped)", "count", cnt)
				}
				continue
			}
			if errors.Is(err, syscall.EBADF) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}

		data := buf[:n]
		for len(data) >= 20 {
			nlLen := int(binary.LittleEndian.Uint32(data[0:4]))
			nlType := binary.LittleEndian.Uint16(data[4:6])
			if nlLen < 20 || nlLen > len(data) {
				break
			}
			if (nlType >> 8) == nfnlSubsysCTNetlink {
				msgType := uint8(nlType & 0xff)
				if ev, ok := parseAuditEvent(msgType, data[20:nlLen], sources); ok {
					m.tracker.HandleEvent(ev)
				}
			}
			step := (nlLen + 3) &^ 3
			if step > len(data) {
				break
			}
			data = data[step:]
		}

		if evicts := m.tracker.Evictions(); evicts > lastEvictCount && time.Since(lastEvictLog) > 30*time.Second {
			m.log.Warn("snell audit active flow map reached capacity, evicted oldest entries",
				"evicted_total", evicts, "max_active", defaultMaxActiveFlows)
			lastEvictCount = evicts
			lastEvictLog = time.Now()
		}
	}
}
