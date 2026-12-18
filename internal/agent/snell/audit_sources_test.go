package snell

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func visitorEvent(local, peer string, port uint16) []byte {
	ip := append(buildNLAttr(ctaIPv4Src, netip.MustParseAddr(local).AsSlice()), buildNLAttr(ctaIPv4Dst, netip.MustParseAddr(peer).AsSlice())...)
	proto := append(buildNLAttr(ctaProtoNum, []byte{6}), buildNLAttr(ctaProtoSrcPort, binary.BigEndian.AppendUint16(nil, port))...)
	reply := append(buildNLAttr(ctaTupleIP, ip), buildNLAttr(ctaTupleProto, proto)...)
	return append(buildNLAttr(ctaTupleReply, reply), buildNLAttr(ctaStatus, binary.BigEndian.AppendUint32(nil, ipsAssured))...)
}

func TestAuditSourceWithoutConnList(t *testing.T) {
	m := NewManager(t.TempDir(), BinPaths{}, nil, nil, nil)
	s := &m.audit.sources
	local := map[netip.Addr]bool{netip.MustParseAddr("192.0.2.1"): true}
	bindings := map[uint32]auditUserBinding{1: {Tag: "demo", UserID: 7, Port: 33001}}
	s.Store(s.buildIndex(bindings, local))
	m.enumErrFn = func(map[int]struct{}) ([]rawSocket, error) {
		t.Fatal("audit must not enumerate sockets")
		return nil, nil
	}
	start := time.Now()
	lookup := func() string { return m.audit.resolveSource("demo", 7, start) }
	a := visitorEvent("192.0.2.1", "203.0.113.10", 33001)
	b := visitorEvent("192.0.2.1", "198.51.100.20", 33001)
	for _, ev := range [][]byte{visitorEvent("192.0.2.2", "203.0.113.10", 33001), visitorEvent("192.0.2.1", "203.0.113.10", 33002), a[:len(a)-8], append(append([]byte{}, a...), buildNLAttr(ctaMark, binary.BigEndian.AppendUint32(nil, AuditMarkPrefix|1))...)} {
		parseAuditEvent(ipctnlMsgCTNew, ev, s)
		if got := lookup(); got != "" {
			t.Fatalf("unrelated or unconfirmed connection attributed to %q", got)
		}
	}
	if _, ok := parseAuditEvent(ipctnlMsgCTNew, a, s); ok {
		t.Fatal("visitor must not enter outbound tracker")
	}
	parseAuditEvent(ipctnlMsgCTDelete, a, s)
	now := time.Now().Add(27 * time.Millisecond)
	m.nowFn = func() time.Time { return now }
	if got := lookup(); got != "203.0.113.10" {
		t.Fatalf("short connection without polling: %q", got)
	}
	s.Store(s.buildIndex(bindings, local))
	parseAuditEvent(ipctnlMsgCTNew, b, s)
	parseAuditEvent(ipctnlMsgCTNew, b, s)
	if got := lookup(); got != "" {
		t.Fatalf("two distinct sources after resync: %q", got)
	}
	now = now.Add(61 * time.Second)
	if got := m.audit.resolveSource("demo", 7, now); got != "" {
		t.Fatalf("expired source: %q", got)
	}
	if got := lookup(); got != "" {
		t.Fatalf("long flow spans two sources: %q", got)
	}
}

func TestAuditSourceConcurrent(t *testing.T) {
	m := NewManager(t.TempDir(), BinPaths{}, nil, nil, nil)
	s := &m.audit.sources
	local := map[netip.Addr]bool{netip.MustParseAddr("192.0.2.1"): true}
	bindings := map[uint32]auditUserBinding{1: {Tag: "demo", UserID: 7, Port: 33001}}
	s.Store(s.buildIndex(bindings, local))
	now := time.Now()
	m.updateSourceSnapshot([]wire.ConnInfo{{InboundTag: "demo", UserID: 7, Source: "198.51.100.20"}}, now)
	a := visitorEvent("192.0.2.1", "203.0.113.10", 33001)
	parseAuditEvent(ipctnlMsgCTNew, a, s)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for range 200 {
				switch i {
				case 0:
					s.Store(s.buildIndex(bindings, local))
				case 1, 2:
					parseAuditEvent(ipctnlMsgCTNew, a, s)
				default:
					if got := m.audit.resolveSource("demo", 7, now); got != "" {
						t.Errorf("event and socket disagree: %q", got)
						return
					}
				}
			}
		})
	}
	wg.Wait()
}
