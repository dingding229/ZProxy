package snell

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/wire"
)

func TestSlotAllocatorPersistence(t *testing.T) {
	dir := t.TempDir()
	a1 := NewSlotAllocator(dir)
	s1, err := a1.Allocate("snell-1", 10)
	if err != nil {
		t.Fatalf("Allocate 1: %v", err)
	}
	s2, err := a1.Allocate("snell-1", 20)
	if err != nil {
		t.Fatalf("Allocate 2: %v", err)
	}
	if s1.Slot == s2.Slot || s1.UID == s2.UID || s1.DNSIP == s2.DNSIP {
		t.Fatalf("expected distinct slots, got %+v and %+v", s1, s2)
	}
	if s1.UID < AuditBaseUID || !strings.HasPrefix(s1.DNSIP, "127.18.") {
		t.Fatalf("unexpected slot values: %+v", s1)
	}

	// Reload from disk: must return identical slots.
	a2 := NewSlotAllocator(dir)
	s1Again, err := a2.Allocate("snell-1", 10)
	if err != nil || s1Again != s1 {
		t.Fatalf("expected persisted slot %+v, got %+v (err=%v)", s1, s1Again, err)
	}
	s3, err := a2.Allocate("snell-1", 30)
	if err != nil || s3.Slot == s1.Slot || s3.Slot == s2.Slot {
		t.Fatalf("unexpected new slot after reload: %+v (err=%v)", s3, err)
	}
}

func TestDNSCacheTTLAndEvictionAndRace(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var nowMu sync.Mutex
	c := NewDNSCache(20)
	c.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	c.Set(1, "93.184.216.34", "Example.COM.", 10*time.Second) // clamped to min 60s
	if got := c.Lookup(1, "93.184.216.34"); got != "example.com" {
		t.Fatalf("expected example.com, got %q", got)
	}
	if got := c.Lookup(2, "93.184.216.34"); got != "" {
		t.Fatalf("expected slot isolation, got %q", got)
	}

	// Advance 61s -> expired
	nowMu.Lock()
	now = now.Add(61 * time.Second)
	nowMu.Unlock()
	if got := c.Lookup(1, "93.184.216.34"); got != "" {
		t.Fatalf("expected expired entry to return empty, got %q", got)
	}

	// Eviction cap + concurrent race test
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				ip := netip.AddrFrom4([4]byte{10, byte(gid), byte(i / 256), byte(i % 256)}).String()
				c.Set(uint32(gid+1), ip, "host.example.com", 120*time.Second)
				_ = c.Lookup(uint32(gid+1), ip)
			}
		}(g)
	}
	wg.Wait()
	if c.Len() > 20 {
		t.Fatalf("expected cache len <= 20, got %d", c.Len())
	}
}

func buildNLAttr(typ uint16, payload []byte) []byte {
	nlaLen := 4 + len(payload)
	padded := (nlaLen + 3) &^ 3
	out := make([]byte, padded)
	binary.LittleEndian.PutUint16(out[0:2], uint16(nlaLen))
	binary.LittleEndian.PutUint16(out[2:4], typ)
	copy(out[4:], payload)
	return out
}

func TestConntrackParseAndFlowTrackerRace(t *testing.T) {
	// Construct a synthetic ctnetlink payload for TCP DESTROY with mark, id, tuple, counters, timestamps.
	var markBuf [4]byte
	binary.BigEndian.PutUint32(markBuf[:], AuditMarkPrefix|7)
	var idBuf [4]byte
	binary.BigEndian.PutUint32(idBuf[:], 4242)
	var dportBuf [2]byte
	binary.BigEndian.PutUint16(dportBuf[:], 443)
	var upBuf, downBuf [8]byte
	binary.BigEndian.PutUint64(upBuf[:], 1234)
	binary.BigEndian.PutUint64(downBuf[:], 5678)

	ipAttr := append(buildNLAttr(ctaIPv4Src, []byte{10, 0, 0, 2}), buildNLAttr(ctaIPv4Dst, []byte{93, 184, 216, 34})...)
	protoAttr := append(buildNLAttr(ctaProtoNum, []byte{6}), buildNLAttr(ctaProtoDstPort, dportBuf[:])...)
	tupleOrig := append(buildNLAttr(ctaTupleIP, ipAttr), buildNLAttr(ctaTupleProto, protoAttr)...)
	cntOrig := buildNLAttr(ctaCountersBytes, upBuf[:])
	cntReply := buildNLAttr(ctaCountersBytes, downBuf[:])

	var payload []byte
	payload = append(payload, buildNLAttr(ctaMark, markBuf[:])...)
	payload = append(payload, buildNLAttr(ctaID, idBuf[:])...)
	payload = append(payload, buildNLAttr(ctaTupleOrig, tupleOrig)...)
	payload = append(payload, buildNLAttr(ctaCountersOrig, cntOrig)...)
	payload = append(payload, buildNLAttr(ctaCountersReply, cntReply)...)

	ev := ParseConntrackPayload(ipctnlMsgCTDelete, payload)
	if ev.Mark != (AuditMarkPrefix|7) || ev.ID != 4242 || ev.Proto != 6 || ev.DstPort != 443 ||
		ev.DstIP.String() != "93.184.216.34" || ev.OrigBytes != 1234 || ev.ReplyBytes != 5678 {
		t.Fatalf("unexpected parsed conntrack event: %+v", ev)
	}

	// FlowTracker: TCP NEW -> UPDATE(FIN_WAIT at +300ms) -> DESTROY at +120s => duration_ms == 300ms!
	base := time.Unix(1700000000, 0)
	curTime := base
	var timeMu sync.Mutex
	var completed []CompletedFlow
	var compMu sync.Mutex

	ft := NewFlowTracker(10, 30*time.Second, 120*time.Second, func(f CompletedFlow) {
		compMu.Lock()
		completed = append(completed, f)
		compMu.Unlock()
	})
	ft.nowFn = func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return curTime
	}

	// Local audit DNS traffic (127.18.0.7:53) must be ignored
	ft.HandleEvent(ConntrackEvent{
		MsgType: ipctnlMsgCTDelete, ID: 99, Mark: AuditMarkPrefix | 7,
		Proto: 17, DstIP: netip.MustParseAddr("127.18.0.7"), DstPort: 53,
	})
	if len(completed) != 0 {
		t.Fatalf("expected local audit DNS to be ignored, got %+v", completed)
	}

	// TCP flow lifecycle
	ft.HandleEvent(ConntrackEvent{
		MsgType: ipctnlMsgCTNew, ID: 4242, Mark: AuditMarkPrefix | 7,
		Proto: 6, DstIP: netip.MustParseAddr("93.184.216.34"), DstPort: 443,
	})
	timeMu.Lock()
	curTime = base.Add(300 * time.Millisecond)
	timeMu.Unlock()
	ft.HandleEvent(ConntrackEvent{
		MsgType: ipctnlMsgCTGet, ID: 4242, Mark: AuditMarkPrefix | 7,
		Proto: 6, TCPState: tcpConntrackFinWait, DstIP: netip.MustParseAddr("93.184.216.34"), DstPort: 443,
	})
	timeMu.Lock()
	curTime = base.Add(120 * time.Second)
	timeMu.Unlock()
	ft.HandleEvent(ev)

	compMu.Lock()
	if len(completed) != 1 || completed[0].DurationMs != 300 || completed[0].Up != 1234 || completed[0].Down != 5678 {
		t.Fatalf("unexpected TCP completed flow: %+v", completed)
	}
	compMu.Unlock()

	// Overflow eviction & concurrent -race test
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				id := uint32(gid*1000 + i + 1)
				ft.HandleEvent(ConntrackEvent{
					MsgType: ipctnlMsgCTNew, ID: id, Mark: AuditMarkPrefix | 1,
					Proto: 6, DstIP: netip.MustParseAddr("1.1.1.1"), DstPort: 443,
				})
				ft.HandleEvent(ConntrackEvent{
					MsgType: ipctnlMsgCTDelete, ID: id, Mark: AuditMarkPrefix | 1,
					Proto: 6, DstIP: netip.MustParseAddr("1.1.1.1"), DstPort: 443,
				})
			}
		}(g)
	}
	wg.Wait()
	if ft.ActiveCount() > 10 {
		t.Fatalf("active count exceeded max: %d", ft.ActiveCount())
	}
}

func TestRenderConfigWithDNS(t *testing.T) {
	noDNS := RenderConfig("0.0.0.0", 30001, "psk123", wire.SnellSettings{Version: 6, Mode: "default"})
	if strings.Contains(noDNS, "dns =") {
		t.Fatalf("expected no dns line when disabled, got:\n%s", noDNS)
	}
	withDNS := RenderConfigWithDNS("0.0.0.0", 30001, "psk123", wire.SnellSettings{Version: 6, Mode: "default"}, "127.18.0.1")
	if !strings.Contains(withDNS, "dns = 127.18.0.1\n") {
		t.Fatalf("expected dns = 127.18.0.1, got:\n%s", withDNS)
	}
}

func TestAuditControllerHandleCompletedFlowClearsSource(t *testing.T) {
	dir := t.TempDir()
	al := accesslog.New(dir)
	al.SetConfig(map[string]bool{"snell-hk": true}, 7)
	defer al.Close()

	ctrl := NewAuditController(dir, al, nil)
	ctrl.mu.Lock()
	ctrl.bindings[1] = auditUserBinding{
		Tag:    "snell-hk",
		UserID: 7,
		Slot:   AuditSlot{Slot: 1, UID: 61001, DNSIP: "127.18.0.1"},
	}
	ctrl.mu.Unlock()
	ctrl.dnsCache.Set(1, "93.184.216.34", "analytics.immersivetranslate.com", time.Minute)

	ctrl.handleCompletedFlow(CompletedFlow{
		Slot:       1,
		Network:    "tcp",
		Source:     "[2a12:a303:102::10a0]:54321",
		DestIP:     "93.184.216.34",
		DestPort:   443,
		Up:         1234,
		Down:       5678,
		DurationMs: 250,
		StartTime:  time.Unix(1700000000, 0).UTC(),
	})

	matches, err := filepath.Glob(filepath.Join(dir, "access-*.log"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected access log file in %s, err=%v", dir, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("read access log: %v", err)
	}
	var rec accesslog.Record
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &rec); err != nil {
		t.Fatalf("unmarshal record %q: %v", string(raw), err)
	}
	if rec.Source != "" {
		t.Fatalf("expected Snell audit record Source to be empty, got %q", rec.Source)
	}
	if rec.Destination != "analytics.immersivetranslate.com:443" || rec.DestIP != "93.184.216.34" || rec.Up != 1234 || rec.Down != 5678 {
		t.Fatalf("unexpected record fields: %+v", rec)
	}
}
