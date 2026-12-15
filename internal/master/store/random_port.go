package store

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"

	"zproxy/internal/wire"
)

const (
	RandomPortMin      = 10000
	RandomPortMax      = 32767
	RandomPortMaxCount = 1000
)

// ErrInvalidInput 表示传入的查询或排序参数非法。
var ErrInvalidInput = errors.New("store: invalid input")

// commonServicePorts 列出 10000–32767 内常见第三方服务端口，随机端口分配时主动避开。
var commonServicePorts = []int{
	10000, // Webmin
	10050, // Zabbix Agent
	10051, // Zabbix Server
	10250, // Kubelet
	10255, // Kubelet read-only
	11211, // Memcached
	15672, // RabbitMQ Management
	19132, // Minecraft Bedrock
	20000, // Usermin
	22222, // Common alternate SSH
	25565, // Minecraft Java
	27017, // MongoDB
	27018, // MongoDB shard
	27019, // MongoDB config
	28017, // MongoDB HTTP
	32400, // Plex Media Server
}

// HostPortOccupancy 描述除 ZProxy 配置占用外的已知宿主机监听端口（如端口防护扫描结果或 SSH 端口）。
type HostPortOccupancy struct {
	Proto string // "tcp" | "udp" | "tcp+udp"
	Port  int
}

// NormalizeRandomPortNetwork 归一化随机端口请求的 network 参数（支持 tcp / udp / tcp+udp）。
func NormalizeRandomPortNetwork(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", wire.ForwardNetTCP:
		return wire.ForwardNetTCP, true
	case wire.ForwardNetUDP:
		return wire.ForwardNetUDP, true
	case wire.ForwardNetTCPUDP, "tcp udp", "tcp_udp":
		return wire.ForwardNetTCPUDP, true
	default:
		return "", false
	}
}

// FindRandomFreePort 使用 crypto/rand 在 [RandomPortMin, RandomPortMax]（10000–32767）范围内
// 从随机起点环形扫描，返回第一段长度为 count 的连续可用端口起点。
// 保证只要区间内存在任意满足条件的连续空闲段就一定能找到；否则返回 ErrNoFreePort。
func FindRandomFreePort(ports *NodePorts, hostPorts []HostPortOccupancy, network string, count int, excludeInboundID int64) (int, error) {
	return FindRandomFreePortExcluding(ports, hostPorts, network, count, excludeInboundID, 0)
}

// FindRandomFreePortExcluding 与 FindRandomFreePort 相同，额外支持按 forwardID 排除自身占用。
func FindRandomFreePortExcluding(ports *NodePorts, hostPorts []HostPortOccupancy, network string, count int, excludeInboundID, excludeForwardID int64) (int, error) {
	normNet, ok := NormalizeRandomPortNetwork(network)
	if !ok || count < 1 || count > RandomPortMaxCount {
		return 0, ErrInvalidInput
	}
	maxStart := RandomPortMax - count + 1
	if maxStart < RandomPortMin {
		return 0, ErrNoFreePort
	}

	var blocked [RandomPortMax + 1]bool
	markRange := func(start, end int) {
		if end < RandomPortMin || start > RandomPortMax {
			return
		}
		if start < RandomPortMin {
			start = RandomPortMin
		}
		if end > RandomPortMax {
			end = RandomPortMax
		}
		for p := start; p <= end; p++ {
			blocked[p] = true
		}
	}

	for _, p := range commonServicePorts {
		markRange(p, p)
	}

	checkTCP := normNet == wire.ForwardNetTCP || normNet == wire.ForwardNetTCPUDP
	checkUDP := normNet == wire.ForwardNetUDP || normNet == wire.ForwardNetTCPUDP

	if ports != nil {
		if checkTCP {
			for _, a := range ports.TCP {
				if a.matchesExclude("inbound", excludeInboundID) || a.matchesExclude("forward", excludeForwardID) {
					continue
				}
				markRange(a.Start, a.End)
			}
		}
		if checkUDP {
			for _, a := range ports.UDP {
				if a.matchesExclude("inbound", excludeInboundID) || a.matchesExclude("forward", excludeForwardID) {
					continue
				}
				markRange(a.Start, a.End)
			}
		}
	}

	for _, hp := range hostPorts {
		if hp.Port < RandomPortMin || hp.Port > RandomPortMax {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(hp.Proto))
		switch proto {
		case "tcp":
			if checkTCP {
				blocked[hp.Port] = true
			}
		case "udp":
			if checkUDP {
				blocked[hp.Port] = true
			}
		default:
			// 未指定或 tcp+udp 时按双协议保守避开
			blocked[hp.Port] = true
		}
	}

	totalStarts := maxStart - RandomPortMin + 1
	nBig, err := rand.Int(rand.Reader, big.NewInt(int64(totalStarts)))
	if err != nil {
		return 0, err
	}
	startOffset := int(nBig.Int64())

	// 两段线性扫描：[RandomPortMin+startOffset, maxStart] 与 [RandomPortMin, RandomPortMin+startOffset-1]
	scanRange := func(from, to int) (int, bool) {
		for cand := from; cand <= to; {
			conflictAt := -1
			for offset := 0; offset < count; offset++ {
				if blocked[cand+offset] {
					conflictAt = cand + offset
					break
				}
			}
			if conflictAt < 0 {
				return cand, true
			}
			cand = conflictAt + 1
		}
		return 0, false
	}

	if p, found := scanRange(RandomPortMin+startOffset, maxStart); found {
		return p, nil
	}
	if startOffset > 0 {
		if p, found := scanRange(RandomPortMin, RandomPortMin+startOffset-1); found {
			return p, nil
		}
	}
	return 0, ErrNoFreePort
}
