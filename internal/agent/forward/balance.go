package forward

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"sort"
	"sync"

	"zproxy/internal/wire"
)

type targetNode struct {
	addr            string
	weight          int
	currentWeight   int
	unhealthy       bool
}

// Balancer 为单条转发规则实现 roundrobin（平滑加权轮询）、iphash（加权一致性哈希）与 failover。
type Balancer struct {
	mu      sync.Mutex
	mode    string
	nodes   []*targetNode
}

func NewBalancer(mode string, targets []wire.ForwardTarget) *Balancer {
	b := &Balancer{}
	b.Update(mode, targets)
	return b
}

// Update 原地更新模式与目标列表，尽量保留已有目标的健康状态。
func (b *Balancer) Update(mode string, targets []wire.ForwardTarget) {
	if mode == "" {
		mode = wire.BalanceRoundRobin
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	oldUnhealthy := make(map[string]bool, len(b.nodes))
	for _, n := range b.nodes {
		oldUnhealthy[n.addr] = n.unhealthy
	}
	b.mode = mode
	nodes := make([]*targetNode, 0, len(targets))
	for _, t := range targets {
		w := t.Weight
		if w <= 0 {
			w = 1
		}
		nodes = append(nodes, &targetNode{
			addr:      t.Addr,
			weight:    w,
			unhealthy: oldUnhealthy[t.Addr],
		})
	}
	b.nodes = nodes
}

// SetHealthy 更新某个目标的健康状态（true 表示健康）。
func (b *Balancer) SetHealthy(addr string, healthy bool) {
	b.mu.Lock()
	for _, n := range b.nodes {
		if n.addr == addr {
			n.unhealthy = !healthy
		}
	}
	b.mu.Unlock()
}

// ResetHealth 将所有目标重置为健康（例如关闭健康检查时）。
func (b *Balancer) ResetHealth() {
	b.mu.Lock()
	for _, n := range b.nodes {
		n.unhealthy = false
	}
	b.mu.Unlock()
}

// Candidates 按当前负载均衡策略返回最多 maxCount 个不重复的候选目标地址。
// 全部目标不健康时自动回退到使用全部目标。
func (b *Balancer) Candidates(sourceIP string, maxCount int) []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.nodes) == 0 || maxCount <= 0 {
		return nil
	}
	if len(b.nodes) == 1 {
		return []string{b.nodes[0].addr}
	}

	pool := make([]*targetNode, 0, len(b.nodes))
	for _, n := range b.nodes {
		if !n.unhealthy {
			pool = append(pool, n)
		}
	}
	if len(pool) == 0 {
		// 全部不健康时退回使用全部目标
		pool = b.nodes
	}

	limit := min(maxCount, len(pool))
	switch b.mode {
	case wire.BalanceFailover:
		out := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			out = append(out, pool[i].addr)
		}
		return out

	case wire.BalanceIPHash:
		return pickWeightedHRW(sourceIP, pool, limit)

	default: // roundrobin：平滑加权轮询
		first := pickSmoothWRR(pool)
		out := make([]string, 0, limit)
		out = append(out, first.addr)
		for _, n := range pool {
			if len(out) >= limit {
				break
			}
			if n == first {
				continue
			}
			out = append(out, n.addr)
		}
		return out
	}
}

// pickSmoothWRR 实现 Nginx 平滑加权轮询算法。
func pickSmoothWRR(pool []*targetNode) *targetNode {
	var best *targetNode
	total := 0
	for _, n := range pool {
		n.currentWeight += n.weight
		total += n.weight
		if best == nil || n.currentWeight > best.currentWeight {
			best = n
		}
	}
	if best != nil {
		best.currentWeight -= total
	}
	return best
}

// pickWeightedHRW 使用加权 Rendezvous Hashing（Highest Random Weight）按来源 IP 选择目标：
// - 满足加权比例分布（score = -ln(u) / weight，取最小者等价于权重比例抽样）；
// - 目标集合增删或健康状态变化时仅迁移最少量的来源 IP。
func pickWeightedHRW(sourceIP string, pool []*targetNode, limit int) []string {
	type scored struct {
		addr  string
		score float64
	}
	items := make([]scored, 0, len(pool))
	var keyBuf [256]byte
	for _, n := range pool {
		need := len(sourceIP) + 1 + len(n.addr)
		var buf []byte
		if need <= len(keyBuf) {
			buf = keyBuf[:0]
		} else {
			buf = make([]byte, 0, need)
		}
		buf = append(buf, sourceIP...)
		buf = append(buf, 0)
		buf = append(buf, n.addr...)
		sum := sha256.Sum256(buf)
		// 映射到 (0, 1]，避免 log(0)
		v := binary.BigEndian.Uint64(sum[:8])
		u := (float64(v) + 1.0) / (float64(math.MaxUint64) + 1.0)
		score := -math.Log(u) / float64(n.weight)
		items = append(items, scored{addr: n.addr, score: score})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score < items[j].score
		}
		return items[i].addr < items[j].addr
	})
	out := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, items[i].addr)
	}
	return out
}
