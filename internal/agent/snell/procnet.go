package snell

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const (
	tcpStateEstablished = 1
)

type rawSocket struct {
	network    string // "tcp" | "udp"
	localPort  int
	remoteIP   netip.Addr // unmapped
	remotePort int
	up         uint64 // client -> server (server tcpi_bytes_received)
	down       uint64 // server -> client (server tcpi_bytes_acked)
}

func enumerateProcNet(ports map[int]struct{}) []rawSocket {
	out, _ := enumerateProcNetWithErr(ports)
	return out
}

func enumerateProcNetWithErr(ports map[int]struct{}) ([]rawSocket, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	type source struct {
		path    string
		network string
		isV6    bool
	}
	sources := []source{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp", true},
		{"/proc/net/udp", "udp", false},
		{"/proc/net/udp6", "udp", true},
	}
	var out []rawSocket
	var firstErr error
	opened := 0
	for _, src := range sources {
		f, err := os.Open(src.path)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		opened++
		out = append(out, parseProcNet(f, src.network, src.isV6, ports)...)
		_ = f.Close()
	}
	if opened == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// parseProcNet 解析 /proc/net/{tcp,tcp6,udp,udp6} 内容，筛选本地端口属于 ports 的连接。
// TCP 仅保留 ESTABLISHED（状态码 01）；UDP 仅保留对端地址与端口均非零的条目。
func parseProcNet(r io.Reader, network string, isV6 bool, ports map[int]struct{}) []rawSocket {
	if len(ports) == 0 {
		return nil
	}
	scanner := bufio.NewScanner(r)
	// /proc/net 单行通常 < 256 字节，适当放宽缓冲避免极长行截断。
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)

	var out []rawSocket
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			if strings.HasPrefix(line, "sl") {
				continue
			}
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		// fields[1] = local_address, fields[2] = rem_address, fields[3] = st
		_, localPort, ok := parseProcAddrPort(fields[1], isV6)
		if !ok {
			continue
		}
		if _, match := ports[localPort]; !match {
			continue
		}
		stateHex := fields[3]
		if network == "tcp" {
			st, err := strconv.ParseUint(stateHex, 16, 8)
			if err != nil || st != tcpStateEstablished {
				continue
			}
		}
		remIP, remPort, ok := parseProcAddrPort(fields[2], isV6)
		if !ok || remPort <= 0 || !remIP.IsValid() || remIP.IsUnspecified() {
			continue
		}
		out = append(out, rawSocket{
			network:    network,
			localPort:  localPort,
			remoteIP:   remIP.Unmap(),
			remotePort: remPort,
		})
	}
	return out
}

// parseProcAddrPort 解析 /proc/net 中的 "<HEX_IP>:<HEX_PORT>" 字段。
// Linux 将 IPv4 输出为 1 个 32 位主机字节序十六进制整数，将 IPv6 输出为 4 个 32 位主机字节序十六进制整数。
func parseProcAddrPort(s string, isV6 bool) (netip.Addr, int, bool) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !isV6 {
		if len(ipHex) != 8 {
			return netip.Addr{}, 0, false
		}
		v, err := strconv.ParseUint(ipHex, 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), int(portVal), true
	}
	if len(ipHex) != 32 {
		return netip.Addr{}, 0, false
	}
	if _, err := hex.DecodeString(ipHex); err != nil {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(ipHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(v))
	}
	return netip.AddrFrom16(b).Unmap(), int(portVal), true
}
