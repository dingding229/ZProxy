//go:build linux

// Package sysinfo 采集 Linux 主机的静态系统信息与心跳指标。
package sysinfo

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"zproxy/internal/wire"
)

// Collect 采集静态系统信息（握手 hello 时发送一次）。
func Collect() wire.SysInfo {
	host, _ := os.Hostname()
	memTotal, _ := readMemInfo()
	diskTotal, _ := readDiskUsage("/")

	return wire.SysInfo{
		Hostname:  host,
		OS:        readOSPrettyName(),
		Kernel:    readKernelVersion(),
		Arch:      runtime.GOARCH,
		CPUModel:  readCPUModel(),
		CPUCores:  runtime.NumCPU(),
		MemTotal:  memTotal,
		DiskTotal: diskTotal,
		BootTime:  readBootTime(),
	}
}

type netSample struct {
	rx uint64
	tx uint64
	at time.Time
}

// Sampler 保存上一次 CPU 和网卡采样值，用于计算心跳周期内的增量速率。
type Sampler struct {
	mu      sync.Mutex
	hasCPU  bool
	prevCPU CPUSample
	hasNet  bool
	prevNet netSample
}

func NewSampler() *Sampler {
	s := &Sampler{}
	if c, ok := readCPUSample(); ok {
		s.hasCPU = true
		s.prevCPU = c
	}
	if rx, tx, ok := readNetDev(); ok {
		s.hasNet = true
		s.prevNet = netSample{rx: rx, tx: tx, at: time.Now()}
	}
	return s
}

// Sample 采集一次心跳指标。
func (s *Sampler) Sample(revision int64) wire.Heartbeat {
	now := time.Now()
	hb := wire.Heartbeat{
		Time:       now.Unix(),
		Revision:   revision,
		Uptime:     readUptime(),
		ProxyConns: 0,
	}

	hb.Load1, hb.Load5, hb.Load15 = readLoadAvg()

	memTotal, memAvail := readMemInfo()
	hb.MemTotal = memTotal
	if memTotal >= memAvail {
		hb.MemUsed = memTotal - memAvail
	}

	diskTotal, diskUsed := readDiskUsage("/")
	hb.DiskTotal = diskTotal
	hb.DiskUsed = diskUsed

	s.mu.Lock()
	defer s.mu.Unlock()

	if cur, ok := readCPUSample(); ok {
		if s.hasCPU {
			hb.CPUPct = CalcCPUPct(s.prevCPU, cur)
		}
		s.prevCPU = cur
		s.hasCPU = true
	}

	if rx, tx, ok := readNetDev(); ok {
		hb.NetRxTotal = rx
		hb.NetTxTotal = tx
		if s.hasNet {
			dt := now.Sub(s.prevNet.at).Seconds()
			if dt > 0 {
				if rx >= s.prevNet.rx {
					hb.NetRxBps = uint64(float64(rx-s.prevNet.rx) / dt)
				}
				if tx >= s.prevNet.tx {
					hb.NetTxBps = uint64(float64(tx-s.prevNet.tx) / dt)
				}
			}
		}
		s.prevNet = netSample{rx: rx, tx: tx, at: now}
		s.hasNet = true
	}

	return hb
}

func readOSPrettyName() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	defer f.Close()
	return ParseOSRelease(f)
}

func readKernelVersion() string {
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if v := strings.TrimSpace(string(b)); v != "" {
			return v
		}
	}
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return ""
	}
	buf := make([]byte, 0, len(u.Release))
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		buf = append(buf, byte(c))
	}
	return string(buf)
}

func readCPUModel() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	var fallback string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if val == "" {
			continue
		}
		switch key {
		case "model name":
			return val
		case "Hardware", "Processor":
			if fallback == "" {
				fallback = val
			}
		}
	}
	return fallback
}

func readMemInfo() (total, available uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	return ParseMemInfo(f)
}

func readDiskUsage(path string) (total, used uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	total = st.Blocks * bsize
	free := st.Bfree * bsize
	if total >= free {
		used = total - free
	}
	return total, used
}

func readBootTime() int64 {
	f, err := os.Open("/proc/stat")
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 && fields[0] == "btime" {
				if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	up := readUptime()
	if up > 0 {
		return time.Now().Unix() - up
	}
	return 0
}

func readUptime() int64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return int64(v)
}

func readLoadAvg() (l1, l5, l15 float64) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(b))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	l1, _ = strconv.ParseFloat(fields[0], 64)
	l5, _ = strconv.ParseFloat(fields[1], 64)
	l15, _ = strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15
}

func readCPUSample() (CPUSample, bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return CPUSample{}, false
	}
	defer f.Close()
	return ParseProcStatCPU(f)
}

func readNetDev() (rxTotal, txTotal uint64, ok bool) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	rx, tx := ParseProcNetDev(f)
	return rx, tx, true
}
