package sysinfo

import (
	"sync"
	"time"

	"zproxy/internal/wire"
)

const minSampleInterval = time.Second

type netSample struct {
	rx uint64
	tx uint64
	at time.Time
}

// Sampler 保存上一次 CPU 和网卡采样值，用于计算心跳周期内的增量速率。
// 当两次采样间隔不足 1 秒时，不计算 CPU% 和速率，也不更新基线，直接沿用上一次有效值（初始为 0）。
type Sampler struct {
	now     func() time.Time
	readCPU func() (CPUSample, bool)
	readNet func() (uint64, uint64, bool)

	mu         sync.Mutex
	hasCPU     bool
	prevCPU    CPUSample
	prevCPUAt  time.Time
	lastCPUPct float64

	hasNet    bool
	prevNet   netSample
	lastRxBps uint64
	lastTxBps uint64
}

// NewSamplerWithDeps 允许测试注入时钟与采样函数。
func NewSamplerWithDeps(
	now func() time.Time,
	readCPU func() (CPUSample, bool),
	readNet func() (uint64, uint64, bool),
) *Sampler {
	if now == nil {
		now = time.Now
	}
	s := &Sampler{
		now:     now,
		readCPU: readCPU,
		readNet: readNet,
	}
	t := now()
	if readCPU != nil {
		if c, ok := readCPU(); ok {
			s.hasCPU = true
			s.prevCPU = c
			s.prevCPUAt = t
		}
	}
	if readNet != nil {
		if rx, tx, ok := readNet(); ok {
			s.hasNet = true
			s.prevNet = netSample{rx: rx, tx: tx, at: t}
		}
	}
	return s
}

func (s *Sampler) sampleCPUAndNet(now time.Time, hb *wire.Heartbeat) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.readCPU != nil {
		if cur, ok := s.readCPU(); ok {
			if !s.hasCPU {
				s.prevCPU = cur
				s.prevCPUAt = now
				s.hasCPU = true
				hb.CPUPct = 0
			} else if now.Sub(s.prevCPUAt) < minSampleInterval {
				hb.CPUPct = s.lastCPUPct
			} else {
				s.lastCPUPct = CalcCPUPct(s.prevCPU, cur)
				s.prevCPU = cur
				s.prevCPUAt = now
				hb.CPUPct = s.lastCPUPct
			}
		}
	}

	if s.readNet != nil {
		if rx, tx, ok := s.readNet(); ok {
			hb.NetRxTotal = rx
			hb.NetTxTotal = tx
			if !s.hasNet {
				s.prevNet = netSample{rx: rx, tx: tx, at: now}
				s.hasNet = true
				hb.NetRxBps = 0
				hb.NetTxBps = 0
			} else if now.Sub(s.prevNet.at) < minSampleInterval {
				hb.NetRxBps = s.lastRxBps
				hb.NetTxBps = s.lastTxBps
			} else {
				dt := now.Sub(s.prevNet.at).Seconds()
				var rxBps, txBps uint64
				if rx >= s.prevNet.rx {
					rxBps = uint64(float64(rx-s.prevNet.rx) / dt)
				}
				if tx >= s.prevNet.tx {
					txBps = uint64(float64(tx-s.prevNet.tx) / dt)
				}
				s.lastRxBps = rxBps
				s.lastTxBps = txBps
				s.prevNet = netSample{rx: rx, tx: tx, at: now}
				hb.NetRxBps = rxBps
				hb.NetTxBps = txBps
			}
		}
	}
}

// ReadNetTotals 读取当前网卡开机以来的累计收发字节数，供进程级流量采集记录分时快照（M16）。
func (s *Sampler) ReadNetTotals() (rx, tx uint64, ok bool) {
	if s == nil || s.readNet == nil {
		return 0, 0, false
	}
	return s.readNet()
}
