package anytls

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"

	"zproxy/internal/core"
)

const (
	anytlsPool4KCap  = frameHeaderSize + 4*1024
	anytlsPool16KCap = frameHeaderSize + 16*1024
	anytlsPool32KCap = frameHeaderSize + 32*1024
	anytlsPool64KCap = frameHeaderSize + maxFramePayload
)

var (
	anytlsFramePool4K  = sync.Pool{New: func() any { b := make([]byte, anytlsPool4KCap); return &b }}
	anytlsFramePool16K = sync.Pool{New: func() any { b := make([]byte, anytlsPool16KCap); return &b }}
	anytlsFramePool32K = sync.Pool{New: func() any { b := make([]byte, anytlsPool32KCap); return &b }}
	anytlsFramePool64K = sync.Pool{New: func() any { b := make([]byte, anytlsPool64KCap); return &b }}
)

type pooledFrameBuf struct {
	pool *sync.Pool
	bp   *[]byte
}

func borrowFrameBuf(need int) ([]byte, pooledFrameBuf) {
	var p *sync.Pool
	switch {
	case need <= anytlsPool4KCap:
		p = &anytlsFramePool4K
	case need <= anytlsPool16KCap:
		p = &anytlsFramePool16K
	case need <= anytlsPool32KCap:
		p = &anytlsFramePool32K
	case need <= anytlsPool64KCap:
		p = &anytlsFramePool64K
	default:
		return make([]byte, need), pooledFrameBuf{}
	}
	bp := p.Get().(*[]byte)
	return (*bp)[:need], pooledFrameBuf{pool: p, bp: bp}
}

func (p pooledFrameBuf) Release() {
	if p.pool != nil && p.bp != nil {
		p.pool.Put(p.bp)
	}
}

// 会话层命令号（依据 anytls/anytls-go docs/protocol.md）。
const (
	CmdWaste               uint8 = 0  // 填充数据，收到后丢弃
	CmdSYN                 uint8 = 1  // 客户端打开新流
	CmdPSH                 uint8 = 2  // 流数据
	CmdFIN                 uint8 = 3  // 关闭流（EOF）
	CmdSettings            uint8 = 4  // 客户端发送配置（v、client、padding-md5）
	CmdAlert               uint8 = 5  // 服务端告警文本，随后关闭会话
	CmdUpdatePaddingScheme uint8 = 6  // 服务端下发新填充方案
	CmdSYNACK              uint8 = 7  // 服务端回复流已打开（v >= 2）
	CmdHeartRequest        uint8 = 8  // 心跳请求（v >= 2）
	CmdHeartResponse       uint8 = 9  // 心跳响应（v >= 2）
	CmdServerSettings      uint8 = 10 // 服务端发送版本协商信息（v >= 2）
)

const (
	frameHeaderSize = 7
	maxFramePayload = 65535
)

// Frame 表示一条 AnyTLS 会话层帧：1B cmd + 4B streamID + 2B length + data。
type Frame struct {
	Command  uint8
	StreamID uint32
	Data     []byte
}

// ReadFrame 从 r 读取一帧完整的 AnyTLS 会话帧。
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [frameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	cmd := hdr[0]
	sid := binary.BigEndian.Uint32(hdr[1:5])
	dlen := binary.BigEndian.Uint16(hdr[5:7])
	var data []byte
	if dlen > 0 {
		data = make([]byte, dlen)
		if _, err := io.ReadFull(r, data); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Command:  cmd,
		StreamID: sid,
		Data:     data,
	}, nil
}

// WriteFrame 将一帧 AnyTLS 会话帧一次性写入 w。
// 按帧大小使用 4K/16K/32K/64K 分级缓冲池，覆盖全部合法帧长（0..65535B）实现零堆分配。
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Data) > maxFramePayload {
		return fmt.Errorf("anytls: frame payload too large (%d)", len(f.Data))
	}
	need := frameHeaderSize + len(f.Data)
	buf, pooled := borrowFrameBuf(need)
	buf[0] = f.Command
	binary.BigEndian.PutUint32(buf[1:5], f.StreamID)
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(f.Data)))
	copy(buf[frameHeaderSize:], f.Data)
	_, err := w.Write(buf)
	pooled.Release()
	return err
}

// ParseSettings 解析以 '\n' 分隔的 key=value 设置负载。
func ParseSettings(data []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

// ReadSocksAddr 读取 RFC 1928 §5 格式的目标地址（ATYP + ADDR + PORT）。
func ReadSocksAddr(r io.Reader) (core.Destination, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return core.Destination{}, err
	}
	var dst core.Destination
	switch atyp[0] {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return core.Destination{}, err
		}
		dst.Addr = netip.AddrFrom4(b)
	case 0x03: // Domain
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return core.Destination{}, err
		}
		if l[0] == 0 {
			return core.Destination{}, fmt.Errorf("anytls: empty domain in socks addr")
		}
		host := make([]byte, l[0])
		if _, err := io.ReadFull(r, host); err != nil {
			return core.Destination{}, err
		}
		dst.Host = string(host)
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return core.Destination{}, err
		}
		dst.Addr = netip.AddrFrom16(b).Unmap()
	default:
		return core.Destination{}, fmt.Errorf("anytls: unsupported socks atyp 0x%02x", atyp[0])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return core.Destination{}, err
	}
	dst.Port = binary.BigEndian.Uint16(portBuf[:])
	return dst, nil
}
