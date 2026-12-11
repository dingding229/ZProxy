package ipblock

import (
	"container/list"
	"net/netip"
	"sort"
	"sync"

	"zproxy/internal/wire"
)

const (
	maxTrackedAuthIPs     = 10000
	maxPortsPerAuthIP     = 32
	maxReportedAuthFails  = 500
	maxTrackedOKAuthIPs   = 10000
)

type failEntry struct {
	ip    netip.Addr
	count int
	ports map[int]struct{}
	elem  *list.Element
}

type okEntry struct {
	ip     netip.Addr
	lastOK int64
	elem   *list.Element
}

// authFailTracker 以有界 O(1) LRU 维护认证失败计数（上限 1 万 IP）与最近成功认证时间，防止扫描打爆内存。
type authFailTracker struct {
	mu       sync.Mutex
	maxFails int
	fails    map[netip.Addr]*failEntry
	failLRU  *list.List

	maxOKs int
	oks    map[netip.Addr]*okEntry
	okLRU  *list.List
}

func newAuthFailTracker(maxFails int) *authFailTracker {
	if maxFails <= 0 {
		maxFails = maxTrackedAuthIPs
	}
	return &authFailTracker{
		maxFails: maxFails,
		fails:    make(map[netip.Addr]*failEntry),
		failLRU:  list.New(),
		maxOKs:   maxTrackedOKAuthIPs,
		oks:      make(map[netip.Addr]*okEntry),
		okLRU:    list.New(),
	}
}

func (t *authFailTracker) recordOK(ip netip.Addr, nowUnix int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur, ok := t.oks[ip]; ok {
		if nowUnix > cur.lastOK {
			cur.lastOK = nowUnix
		}
		t.okLRU.MoveToFront(cur.elem)
		return
	}
	if len(t.oks) >= t.maxOKs {
		if back := t.okLRU.Back(); back != nil {
			old := back.Value.(*okEntry)
			delete(t.oks, old.ip)
			t.okLRU.Remove(back)
		}
	}
	e := &okEntry{ip: ip, lastOK: nowUnix}
	e.elem = t.okLRU.PushFront(e)
	t.oks[ip] = e
}

func (t *authFailTracker) recordFail(ip netip.Addr, port int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur, ok := t.fails[ip]; ok {
		cur.count++
		if port > 0 && len(cur.ports) < maxPortsPerAuthIP {
			cur.ports[port] = struct{}{}
		}
		t.failLRU.MoveToFront(cur.elem)
		return
	}
	if len(t.fails) >= t.maxFails {
		if back := t.failLRU.Back(); back != nil {
			old := back.Value.(*failEntry)
			delete(t.fails, old.ip)
			t.failLRU.Remove(back)
		}
	}
	ports := make(map[int]struct{}, 4)
	if port > 0 {
		ports[port] = struct{}{}
	}
	e := &failEntry{
		ip:    ip,
		count: 1,
		ports: ports,
	}
	e.elem = t.failLRU.PushFront(e)
	t.fails[ip] = e
}

func (t *authFailTracker) drainFailures() []wire.IPBlockAuthFails {
	t.mu.Lock()
	if len(t.fails) == 0 {
		t.mu.Unlock()
		return nil
	}
	out := make([]wire.IPBlockAuthFails, 0, len(t.fails))
	for _, fe := range t.fails {
		var ports []int
		if len(fe.ports) > 0 {
			ports = make([]int, 0, len(fe.ports))
			for p := range fe.ports {
				ports = append(ports, p)
			}
			sort.Ints(ports)
		}
		var lastOK int64
		if okEnt, ok := t.oks[fe.ip]; ok {
			lastOK = okEnt.lastOK
		}
		out = append(out, wire.IPBlockAuthFails{
			IP:     fe.ip.String(),
			Count:  fe.count,
			Ports:  ports,
			LastOK: lastOK,
		})
	}
	clear(t.fails)
	t.failLRU.Init()
	t.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > maxReportedAuthFails {
		out = out[:maxReportedAuthFails]
	}
	return out
}
