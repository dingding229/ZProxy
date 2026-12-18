package snell

import (
	"container/list"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	nfnlSubsysCTNetlink = 1

	ipctnlMsgCTNew    uint8 = 0
	ipctnlMsgCTGet    uint8 = 1
	ipctnlMsgCTDelete uint8 = 2

	// Netlink conntrack attributes (linux/netfilter/nfnetlink_conntrack.h)
	ctaTupleOrig     uint16 = 1
	ctaProtoInfo     uint16 = 4
	ctaMark          uint16 = 8
	ctaCountersOrig  uint16 = 9
	ctaCountersReply uint16 = 10
	ctaID            uint16 = 12
	ctaTimestamp     uint16 = 20

	ctaTupleIP    uint16 = 1
	ctaTupleProto uint16 = 2

	ctaIPv4Src uint16 = 1
	ctaIPv4Dst uint16 = 2
	ctaIPv6Src uint16 = 3
	ctaIPv6Dst uint16 = 4

	ctaProtoNum     uint16 = 1
	ctaProtoSrcPort uint16 = 2
	ctaProtoDstPort uint16 = 3

	ctaProtoInfoTCP      uint16 = 1
	ctaProtoInfoTCPState uint16 = 1

	ctaCountersBytes uint16 = 2

	ctaTimestampStart uint16 = 1
	ctaTimestampStop  uint16 = 2

	// Linux TCP conntrack states (linux/netfilter/nf_conntrack_tcp.h)
	tcpConntrackFinWait   uint8 = 4
	tcpConntrackCloseWait uint8 = 5
	tcpConntrackLastAck   uint8 = 6
	tcpConntrackTimeWait  uint8 = 7
	tcpConntrackClose     uint8 = 8

	defaultMaxActiveFlows = 200000
)

// ConntrackEvent 是从 NETLINK_NETFILTER 解析出的单条 conntrack 事件。
type ConntrackEvent struct {
	MsgType    uint8 // ipctnlMsgCTNew / ipctnlMsgCTGet (update) / ipctnlMsgCTDelete
	ID         uint32
	Mark       uint32
	Proto      uint8 // 6=TCP, 17=UDP
	TCPState   uint8
	SrcIP      netip.Addr
	SrcPort    uint16
	DstIP      netip.Addr
	DstPort    uint16
	OrigBytes  uint64
	ReplyBytes uint64
	TSStartNS  uint64
	TSStopNS   uint64
}

func parseNLAttrs(b []byte, fn func(t uint16, v []byte)) {
	for len(b) >= 4 {
		nlaLen := int(binary.LittleEndian.Uint16(b[0:2]))
		nlaType := binary.LittleEndian.Uint16(b[2:4]) & 0x3fff
		if nlaLen < 4 || nlaLen > len(b) {
			break
		}
		fn(nlaType, b[4:nlaLen])
		step := (nlaLen + 3) &^ 3
		if step > len(b) {
			break
		}
		b = b[step:]
	}
}

// ParseConntrackPayloadMarked 先单层快扫顶级属性中的 ctaMark：
// 若 mark == 0（非审计流量）则直接丢弃，跳过所有嵌套 tuple/counter 解析（PREAUDIT-agent #17）。
func ParseConntrackPayloadMarked(msgType uint8, payload []byte) (ConntrackEvent, bool) {
	return parseAuditEvent(msgType, payload, nil)
}

func parseAuditEvent(msgType uint8, payload []byte, sources *auditSources) (ConntrackEvent, bool) {
	var mark, status uint32
	var reply []byte
	parseNLAttrs(payload, func(t uint16, v []byte) {
		switch t {
		case ctaMark:
			if len(v) == 4 {
				mark = binary.BigEndian.Uint32(v)
			}
		case ctaStatus:
			if len(v) == 4 {
				status = binary.BigEndian.Uint32(v)
			}
		case ctaTupleReply:
			reply = v
		}
	})
	if sources != nil && msgType == ipctnlMsgCTNew && status&ipsAssured != 0 && mark&auditMarkMask != AuditMarkPrefix {
		sources.observe(reply)
	}
	if mark == 0 {
		return ConntrackEvent{}, false
	}
	return ParseConntrackPayload(msgType, payload), true
}

func parseCTTuple(v []byte, ev *ConntrackEvent) {
	parseNLAttrs(v, func(t2 uint16, v2 []byte) {
		switch t2 {
		case ctaTupleIP:
			parseNLAttrs(v2, func(t3 uint16, v3 []byte) {
				switch t3 {
				case ctaIPv4Src:
					if len(v3) == 4 {
						ev.SrcIP = netip.AddrFrom4([4]byte(v3))
					}
				case ctaIPv4Dst:
					if len(v3) == 4 {
						ev.DstIP = netip.AddrFrom4([4]byte(v3))
					}
				case ctaIPv6Src:
					if len(v3) == 16 {
						ev.SrcIP = netip.AddrFrom16([16]byte(v3)).Unmap()
					}
				case ctaIPv6Dst:
					if len(v3) == 16 {
						ev.DstIP = netip.AddrFrom16([16]byte(v3)).Unmap()
					}
				}
			})
		case ctaTupleProto:
			parseNLAttrs(v2, func(t3 uint16, v3 []byte) {
				switch t3 {
				case ctaProtoNum:
					if len(v3) >= 1 {
						ev.Proto = v3[0]
					}
				case ctaProtoSrcPort:
					if len(v3) == 2 {
						ev.SrcPort = binary.BigEndian.Uint16(v3)
					}
				case ctaProtoDstPort:
					if len(v3) == 2 {
						ev.DstPort = binary.BigEndian.Uint16(v3)
					}
				}
			})
		}
	})
}

// ParseConntrackPayload 解析单个 ctnetlink 消息体（跳过 nlmsghdr 16B 与 nfgenmsg 4B 后的属性段）。
func ParseConntrackPayload(msgType uint8, payload []byte) ConntrackEvent {
	ev := ConntrackEvent{MsgType: msgType}
	parseNLAttrs(payload, func(t uint16, v []byte) {
		switch t {
		case ctaMark:
			if len(v) == 4 {
				ev.Mark = binary.BigEndian.Uint32(v)
			}
		case ctaID:
			if len(v) == 4 {
				ev.ID = binary.BigEndian.Uint32(v)
			}
		case ctaTupleOrig:
			parseCTTuple(v, &ev)
		case ctaProtoInfo:
			parseNLAttrs(v, func(t2 uint16, v2 []byte) {
				if t2 == ctaProtoInfoTCP {
					parseNLAttrs(v2, func(t3 uint16, v3 []byte) {
						if t3 == ctaProtoInfoTCPState && len(v3) >= 1 {
							ev.TCPState = v3[0]
						}
					})
				}
			})
		case ctaCountersOrig:
			parseNLAttrs(v, func(t2 uint16, v2 []byte) {
				if t2 == ctaCountersBytes && len(v2) == 8 {
					ev.OrigBytes = binary.BigEndian.Uint64(v2)
				}
			})
		case ctaCountersReply:
			parseNLAttrs(v, func(t2 uint16, v2 []byte) {
				if t2 == ctaCountersBytes && len(v2) == 8 {
					ev.ReplyBytes = binary.BigEndian.Uint64(v2)
				}
			})
		case ctaTimestamp:
			parseNLAttrs(v, func(t2 uint16, v2 []byte) {
				switch t2 {
				case ctaTimestampStart:
					if len(v2) == 8 {
						ev.TSStartNS = binary.BigEndian.Uint64(v2)
					}
				case ctaTimestampStop:
					if len(v2) == 8 {
						ev.TSStopNS = binary.BigEndian.Uint64(v2)
					}
				}
			})
		}
	})
	return ev
}

func isTCPClosingState(st uint8) bool {
	return st == tcpConntrackFinWait ||
		st == tcpConntrackCloseWait ||
		st == tcpConntrackLastAck ||
		st == tcpConntrackTimeWait ||
		st == tcpConntrackClose
}

// CompletedFlow 是一条在 DESTROY 时产出的 Snell 外连审计记录。
type CompletedFlow struct {
	Slot       uint32
	Network    string // "tcp" | "udp"
	Source     string
	DestIP     string
	DestPort   uint16
	Up         uint64
	Down       uint64
	StartTime  time.Time
	DurationMs int64
}

type trackedFlow struct {
	id         uint32
	slot       uint32
	proto      uint8
	source     string
	destIP     string
	destPort   uint16
	startTime  time.Time
	endTime    time.Time // TCP 首次进入 FIN_WAIT/CLOSE_WAIT/LAST_ACK/TIME_WAIT/CLOSE 时记录
	insertedAt int64     // 单调序号，用于超限时淘汰最旧条目
	elem       *list.Element
}

// FlowTracker 跟踪活跃 Snell 外连（NEW -> UPDATE -> DESTROY），在 DESTROY 时输出完整记录。
type FlowTracker struct {
	maxActive        int
	udpTimeout       time.Duration
	udpStreamTimeout time.Duration
	nowFn            func() time.Time
	onComplete       func(CompletedFlow)

	mu        sync.Mutex
	active    map[uint32]*trackedFlow
	order     *list.List // 插入顺序链表，Front 最旧，O(1) 淘汰与删除
	seq       int64
	evictions atomic.Uint64
}

func NewFlowTracker(maxActive int, udpTimeout, udpStreamTimeout time.Duration, onComplete func(CompletedFlow)) *FlowTracker {
	if maxActive <= 0 {
		maxActive = defaultMaxActiveFlows
	}
	if udpTimeout <= 0 {
		udpTimeout = 30 * time.Second
	}
	if udpStreamTimeout <= 0 {
		udpStreamTimeout = 120 * time.Second
	}
	return &FlowTracker{
		maxActive:        maxActive,
		udpTimeout:       udpTimeout,
		udpStreamTimeout: udpStreamTimeout,
		nowFn:            time.Now,
		onComplete:       onComplete,
		active:           make(map[uint32]*trackedFlow),
		order:            list.New(),
	}
}

func (ft *FlowTracker) Evictions() uint64 { return ft.evictions.Load() }

func (ft *FlowTracker) ActiveCount() int {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return len(ft.active)
}

// HandleEvent 处理单条解析后的 ConntrackEvent；仅处理匹配 AuditMarkPrefix 且目标非环回/非本地审计 DNS 的 TCP/UDP 外连。
func (ft *FlowTracker) HandleEvent(ev ConntrackEvent) {
	if (ev.Mark & auditMarkMask) != AuditMarkPrefix {
		return
	}
	if ev.Proto != 6 && ev.Proto != 17 {
		return
	}
	if !ev.DstIP.IsValid() || ev.DstIP.Unmap().IsLoopback() || IsAuditDNSIP(ev.DstIP) {
		return
	}
	slot := ev.Mark & auditSlotMask
	if slot == 0 {
		return
	}
	now := ft.nowFn()

	switch ev.MsgType {
	case ipctnlMsgCTNew:
		start := now
		if ev.TSStartNS > 0 {
			start = time.Unix(0, int64(ev.TSStartNS))
		}
		src := ""
		if ev.SrcIP.IsValid() {
			src = net.JoinHostPort(ev.SrcIP.Unmap().String(), strconv.Itoa(int(ev.SrcPort)))
		}
		ft.mu.Lock()
		if f, exists := ft.active[ev.ID]; !exists {
			if len(ft.active) >= ft.maxActive {
				ft.evictOldestLocked()
			}
			ft.seq++
			tf := &trackedFlow{
				id:         ev.ID,
				slot:       slot,
				proto:      ev.Proto,
				source:     src,
				destIP:     ev.DstIP.Unmap().String(),
				destPort:   ev.DstPort,
				startTime:  start,
				insertedAt: ft.seq,
			}
			tf.elem = ft.order.PushBack(tf)
			ft.active[ev.ID] = tf
		} else if ev.Proto == 6 && isTCPClosingState(ev.TCPState) && f.endTime.IsZero() {
			// Linux 内核 ctnetlink_conntrack_event 发往 NFNLGRP_CONNTRACK_UPDATE 的消息类型为 IPCTNL_MSG_CT_NEW (0)
			f.endTime = now
		}
		ft.mu.Unlock()

	case ipctnlMsgCTGet: // NFNLGRP_CONNTRACK_UPDATE
		if ev.Proto != 6 || !isTCPClosingState(ev.TCPState) {
			return
		}
		ft.mu.Lock()
		if f, ok := ft.active[ev.ID]; ok && f.endTime.IsZero() {
			f.endTime = now
		}
		ft.mu.Unlock()

	case ipctnlMsgCTDelete: // NFNLGRP_CONNTRACK_DESTROY
		ft.mu.Lock()
		f := ft.active[ev.ID]
		if f != nil {
			if f.elem != nil {
				ft.order.Remove(f.elem)
			}
			delete(ft.active, ev.ID)
		}
		ft.mu.Unlock()

		var start time.Time
		var end time.Time
		source := ""
		if f != nil {
			start = f.startTime
			end = f.endTime
			source = f.source
		} else {
			if ev.TSStartNS > 0 {
				start = time.Unix(0, int64(ev.TSStartNS))
			} else {
				start = now
			}
			if ev.SrcIP.IsValid() {
				source = net.JoinHostPort(ev.SrcIP.Unmap().String(), strconv.Itoa(int(ev.SrcPort)))
			}
		}

		var dur time.Duration
		netName := "tcp"
		if ev.Proto == 17 {
			netName = "udp"
			// UDP 近似时长：DESTROY 时刻减去内核 UDP conntrack 超时（双向流按 stream_timeout，单向按 udp_timeout）。
			stop := now
			if ev.TSStopNS > 0 {
				stop = time.Unix(0, int64(ev.TSStopNS))
			}
			timeout := ft.udpTimeout
			if ev.ReplyBytes > 0 {
				timeout = ft.udpStreamTimeout
			}
			dur = stop.Sub(start) - timeout
			if dur < 0 {
				dur = 0
			}
		} else {
			if !end.IsZero() {
				dur = end.Sub(start)
			} else if ev.TSStopNS > 0 && ev.TSStartNS > 0 && ev.TSStopNS >= ev.TSStartNS {
				dur = time.Duration(ev.TSStopNS - ev.TSStartNS)
			} else {
				dur = now.Sub(start)
			}
			if dur < 0 {
				dur = 0
			}
		}

		if ft.onComplete != nil {
			ft.onComplete(CompletedFlow{
				Slot:       slot,
				Network:    netName,
				Source:     source,
				DestIP:     ev.DstIP.Unmap().String(),
				DestPort:   ev.DstPort,
				Up:         ev.OrigBytes,
				Down:       ev.ReplyBytes,
				StartTime:  start,
				DurationMs: dur.Milliseconds(),
			})
		}
	}
}

func (ft *FlowTracker) evictOldestLocked() {
	front := ft.order.Front()
	if front == nil {
		return
	}
	tf := front.Value.(*trackedFlow)
	ft.order.Remove(front)
	delete(ft.active, tf.id)
	ft.evictions.Add(1)
}
