//go:build linux

package snell

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"syscall"
	"unsafe"
)

const (
	netlinkSockDiag    = 4
	sockDiagByFamily   = 20
	sockDestroy        = 21
	inetDiagInfo       = 2
	inetDiagNoCookie   = 0xffffffff
	inetDiagReqV2Size  = 56
	inetDiagMsgSize    = 72
	tcpInfoBytesAckOff = 120 // offsetof(struct tcp_info, tcpi_bytes_acked)
	tcpInfoBytesRcvOff = 128 // offsetof(struct tcp_info, tcpi_bytes_received)
	tcpInfoMinSize     = 136
)

var (
	errSocketNotFound         = errors.New("snell: socket not found")
	errSockDestroyUnsupported = errors.New("snell: SOCK_DESTROY unsupported")
)

type diagSocketEntry struct {
	inode  uint64
	raw    rawSocket
	family uint8
	sockID [48]byte // raw struct inet_diag_sockid
}

func enumerateSnellSockets(ports map[int]struct{}, log *slog.Logger) []rawSocket {
	out, _ := enumerateSnellSocketsWithErr(ports, log)
	return out
}

func enumerateSnellSocketsWithErr(ports map[int]struct{}, log *slog.Logger) ([]rawSocket, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	entries, err := dumpInetDiagSockets(ports)
	if err != nil {
		if log != nil {
			log.Debug("inet_diag unavailable, falling back to /proc/net", "err", err)
		}
		return enumerateProcNetWithErr(ports)
	}
	out := make([]rawSocket, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.raw)
	}
	return out, nil
}

func dumpInetDiagSockets(ports map[int]struct{}) ([]diagSocketEntry, error) {
	return dumpFilteredSockets(context.Background(), ports, nil)
}

// A non-nil inode set requests only established TCP sockets owned by those FDs.
func dumpFilteredSockets(ctx context.Context, ports map[int]struct{}, inodes map[uint64]targetOwner) ([]diagSocketEntry, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return nil, fmt.Errorf("socket(AF_NETLINK, NETLINK_SOCK_DIAG): %w", err)
	}
	defer syscall.Close(fd)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 2})

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return nil, fmt.Errorf("bind(AF_NETLINK): %w", err)
	}

	type query struct {
		family  uint8
		proto   uint8
		network string
		states  uint32
		ext     uint8
		seq     uint32
	}
	queries := []query{
		{syscall.AF_INET, syscall.IPPROTO_TCP, "tcp", 1 << tcpStateEstablished, 1 << (inetDiagInfo - 1), 1},
		{syscall.AF_INET6, syscall.IPPROTO_TCP, "tcp", 1 << tcpStateEstablished, 1 << (inetDiagInfo - 1), 2},
		{syscall.AF_INET, syscall.IPPROTO_UDP, "udp", 0xffffffff, 0, 3},
		{syscall.AF_INET6, syscall.IPPROTO_UDP, "udp", 0xffffffff, 0, 4},
	}

	var all []diagSocketEntry
	buf := make([]byte, 64*1024)

	if inodes != nil {
		queries = queries[:2]
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 150000})
	}
	for _, q := range queries {
		entries, err := dumpInetDiagOne(ctx, fd, buf, q.family, q.proto, q.network, q.states, q.ext, q.seq, ports, inodes)
		if err != nil {
			// IPv6 在禁用了 IPv6 的内核上可能返回 EAFNOSUPPORT，跳过该族继续查其余族。
			if q.family == syscall.AF_INET6 && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.ENOENT)) {
				continue
			}
			// UDP diag 模块（udp_diag）可能未加载，返回 ENOENT / EOPNOTSUPP 时不影响 TCP 结果。
			if q.proto == syscall.IPPROTO_UDP && (errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EOPNOTSUPP)) {
				continue
			}
			return append(all, entries...), err
		}
		all = append(all, entries...)
	}
	return all, nil
}

func dumpInetDiagOne(
	ctx context.Context,
	fd int,
	buf []byte,
	family, proto uint8,
	network string,
	states uint32,
	ext uint8,
	seq uint32,
	ports map[int]struct{},
	inodes map[uint64]targetOwner,
) ([]diagSocketEntry, error) {
	req := buildInetDiagReq(sockDiagByFamily, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, seq, family, proto, ext, states, nil)
	dst := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(fd, req, 0, dst); err != nil {
		return nil, err
	}

	var out []diagSocketEntry
	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return out, nil
			case syscall.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					errno := int32(binary.NativeEndian.Uint32(m.Data[:4]))
					if errno == 0 {
						continue
					}
					return nil, syscall.Errno(-errno)
				}
				return nil, errors.New("netlink error")
			case sockDiagByFamily:
				if len(m.Data) < inetDiagMsgSize {
					continue
				}
				inode := uint64(binary.NativeEndian.Uint32(m.Data[68:72]))
				if inodes != nil {
					if _, ok := inodes[inode]; !ok {
						continue
					}
				}
				entry, ok := parseInetDiagMsg(m.Data, network, ports)
				if ok {
					entry.inode = inode
					out = append(out, entry)
				}
			}
		}
	}
}

func buildInetDiagReq(
	msgType uint16,
	flags uint16,
	seq uint32,
	family, proto, ext uint8,
	states uint32,
	sockID *[48]byte,
) []byte {
	totalLen := syscall.NLMSG_HDRLEN + inetDiagReqV2Size
	b := make([]byte, totalLen)

	// nlmsghdr
	hdr := (*syscall.NlMsghdr)(unsafe.Pointer(&b[0]))
	hdr.Len = uint32(totalLen)
	hdr.Type = msgType
	hdr.Flags = flags
	hdr.Seq = seq

	// inet_diag_req_v2
	p := b[syscall.NLMSG_HDRLEN:]
	p[0] = family
	p[1] = proto
	p[2] = ext
	p[3] = 0
	binary.NativeEndian.PutUint32(p[4:8], states)
	if sockID != nil {
		copy(p[8:56], sockID[:])
	} else {
		// INET_DIAG_NOCOOKIE = ~0U
		binary.NativeEndian.PutUint32(p[48:52], inetDiagNoCookie)
		binary.NativeEndian.PutUint32(p[52:56], inetDiagNoCookie)
	}
	return b
}

func parseInetDiagMsg(data []byte, network string, ports map[int]struct{}) (diagSocketEntry, bool) {
	if len(data) < inetDiagMsgSize {
		return diagSocketEntry{}, false
	}
	family := data[0]
	state := data[1]
	if network == "tcp" && state != tcpStateEstablished {
		return diagSocketEntry{}, false
	}

	sockID := data[4:52]
	localPort := int(binary.BigEndian.Uint16(sockID[0:2]))
	if _, match := ports[localPort]; ports != nil && !match {
		return diagSocketEntry{}, false
	}
	remotePort := int(binary.BigEndian.Uint16(sockID[2:4]))
	if remotePort <= 0 {
		return diagSocketEntry{}, false
	}

	var remoteIP netip.Addr
	switch family {
	case syscall.AF_INET:
		var a [4]byte
		copy(a[:], sockID[20:24])
		remoteIP = netip.AddrFrom4(a)
	case syscall.AF_INET6:
		var a [16]byte
		copy(a[:], sockID[20:36])
		remoteIP = netip.AddrFrom16(a).Unmap()
	default:
		return diagSocketEntry{}, false
	}
	if !remoteIP.IsValid() || remoteIP.IsUnspecified() {
		return diagSocketEntry{}, false
	}

	var up, down uint64
	if network == "tcp" && len(data) > inetDiagMsgSize {
		up, down = parseTCPInfoFromAttrs(data[inetDiagMsgSize:])
	}

	var rawID [48]byte
	copy(rawID[:], sockID)
	return diagSocketEntry{
		raw: rawSocket{
			network:    network,
			localPort:  localPort,
			remoteIP:   remoteIP,
			remotePort: remotePort,
			up:         up,
			down:       down,
		},
		family: family,
		sockID: rawID,
	}, true
}

func parseTCPInfoFromAttrs(attrs []byte) (up, down uint64) {
	for len(attrs) >= 4 {
		attrLen := int(binary.NativeEndian.Uint16(attrs[0:2]))
		attrType := binary.NativeEndian.Uint16(attrs[2:4]) & 0x3fff
		if attrLen < 4 || attrLen > len(attrs) {
			break
		}
		if attrType == inetDiagInfo {
			payload := attrs[4:attrLen]
			if len(payload) >= tcpInfoMinSize {
				// 服务端视角：tcpi_bytes_received 为客户端发往服务端（Up），tcpi_bytes_acked 为服务端发往客户端（Down）
				down = binary.NativeEndian.Uint64(payload[tcpInfoBytesAckOff : tcpInfoBytesAckOff+8])
				up = binary.NativeEndian.Uint64(payload[tcpInfoBytesRcvOff : tcpInfoBytesRcvOff+8])
			}
			return up, down
		}
		// 4 字节对齐推进
		step := (attrLen + 3) &^ 3
		if step <= 0 || step > len(attrs) {
			break
		}
		attrs = attrs[step:]
	}
	return 0, 0
}

// destroyTCPSocket 使用 Linux NETLINK_SOCK_DIAG 的 SOCK_DESTROY 断开指定的 TCP 连接。
// 若连接已不存在返回 errSocketNotFound；若内核不支持或无权限返回具体 errno 供调用方退回进程重启。
func destroyTCPSocket(key snellConnKey) error {
	ports := map[int]struct{}{key.localPort: {}}
	entries, err := dumpInetDiagSockets(ports)
	if err != nil {
		return err
	}
	wantIP := key.remoteIP.Unmap()
	var matches []diagSocketEntry
	for _, e := range entries {
		if e.raw.network != "tcp" {
			continue
		}
		if e.raw.localPort == key.localPort && e.raw.remotePort == key.remotePort && e.raw.remoteIP.Unmap() == wantIP {
			matches = append(matches, e)
		}
	}
	if len(matches) == 0 {
		return errSocketNotFound
	}

	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return err
	}

	dst := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	buf := make([]byte, 4096)
	for i, m := range matches {
		req := buildInetDiagReq(
			sockDestroy,
			syscall.NLM_F_REQUEST|syscall.NLM_F_ACK,
			uint32(100+i),
			m.family,
			syscall.IPPROTO_TCP,
			0,
			1<<tcpStateEstablished,
			&m.sockID,
		)
		if err := syscall.Sendto(fd, req, 0, dst); err != nil {
			return err
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, msg := range msgs {
			if msg.Header.Type == syscall.NLMSG_ERROR && len(msg.Data) >= 4 {
				errno := int32(binary.NativeEndian.Uint32(msg.Data[:4]))
				if errno == 0 || syscall.Errno(-errno) == syscall.ENOENT {
					continue
				}
				return syscall.Errno(-errno)
			}
		}
	}
	return nil
}
