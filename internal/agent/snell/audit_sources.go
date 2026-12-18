package snell

import (
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	ctaTupleReply = 2
	ctaStatus     = 3
	ipsAssured    = 1 << 2
)

// 只保存最近两个不同来源。任意截止时间之后是否出现过多个 IP，
// 只需检查第二个时间戳，空间与审计用户数成正比而非与连接数成正比。
type sourcePair struct{ latest, previous sourceIPRecord }
type sourceHistory = atomic.Pointer[sourcePair]
type sourceIndex struct {
	local map[netip.Addr]bool
	ports map[uint16]*sourceHistory
	users map[procKey]*sourceHistory
}
type auditSources struct{ atomic.Pointer[sourceIndex] }

// 只在审计配置成功同步时更新，事件处理和日志查询都不枚举网卡或套接字。
func (s *auditSources) prepare(bindings map[uint32]auditUserBinding, log *slog.Logger) *sourceIndex {
	local := make(map[netip.Addr]bool)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		log.Warn("snell audit: cannot enumerate local addresses for source attribution", "err", err)
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipnet.IP); ok {
				local[ip.Unmap()] = true
			}
		}
	}
	return s.buildIndex(bindings, local)
}

func (s *auditSources) buildIndex(bindings map[uint32]auditUserBinding, local map[netip.Addr]bool) *sourceIndex {
	old := s.Load()
	idx := &sourceIndex{local: local, ports: make(map[uint16]*sourceHistory), users: make(map[procKey]*sourceHistory)}
	for _, b := range bindings {
		if b.Port <= 0 || b.Port > 65535 {
			continue
		}
		k := procKey{tag: b.Tag, userID: b.UserID}
		var h *sourceHistory
		if old != nil {
			h = old.users[k]
		}
		if h == nil {
			h = new(sourceHistory)
		}
		idx.users[k] = h
		port := uint16(b.Port)
		if _, dup := idx.ports[port]; dup {
			h = nil
		}
		idx.ports[port] = h
	}
	return idx
}

// 已确认连接的 reply 元组从本机监听端口指向实际 peer，兼容 DNAT。
// 不能只匹配原方向目的端口，否则发往远端同号端口的流量也会混进来。
func (s *auditSources) observe(reply []byte) {
	idx := s.Load()
	if idx == nil {
		return
	}
	var r ConntrackEvent
	parseCTTuple(reply, &r)
	h := idx.ports[r.SrcPort]
	if h == nil || r.Proto != 6 || !idx.local[r.SrcIP] || !r.DstIP.IsValid() || r.DstIP.IsLoopback() || r.DstIP.IsUnspecified() {
		return
	}
	ip := r.DstIP.String()
	for {
		old := h.Load()
		next := &sourcePair{latest: sourceIPRecord{ip: ip, lastSeen: time.Now()}}
		if old != nil {
			next.previous = old.latest
			if old.latest.ip == ip {
				next.previous = old.previous
			}
		}
		if h.CompareAndSwap(old, next) {
			return
		}
	}
}

func (s *auditSources) lookup(k procKey) *sourcePair {
	if idx := s.Load(); idx != nil {
		if h := idx.users[k]; h != nil {
			return h.Load()
		}
	}
	return nil
}
