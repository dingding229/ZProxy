//go:build linux

// Package sysinfo 采集 Linux 主机的静态系统信息与心跳指标。
package sysinfo

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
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

func NewSampler() *Sampler {
	return NewSamplerWithDeps(time.Now, readCPUSample, readNetDev)
}

// Sample 采集一次心跳指标。
func (s *Sampler) Sample(revision int64) wire.Heartbeat {
	now := s.now()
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

	s.sampleCPUAndNet(now, &hb)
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
