package sysinfo

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// CPUSample 表示 /proc/stat 中一次 CPU 累计时钟 tick 采样。
type CPUSample struct {
	Total uint64
	Idle  uint64
}

// ParseOSRelease 从 /etc/os-release 内容中提取 PRETTY_NAME。
func ParseOSRelease(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			val := strings.TrimPrefix(line, "PRETTY_NAME=")
			val = strings.Trim(val, `"'`)
			if val != "" {
				return val
			}
		}
	}
	return "Linux"
}

// ParseMemInfo 解析 /proc/meminfo，返回总内存和可用内存（字节）。
func ParseMemInfo(r io.Reader) (total, available uint64) {
	var memFree, buffers, cached uint64
	var hasAvail bool
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		// /proc/meminfo 单位为 kB
		bytes := val * 1024
		switch fields[0] {
		case "MemTotal:":
			total = bytes
		case "MemAvailable:":
			available = bytes
			hasAvail = true
		case "MemFree:":
			memFree = bytes
		case "Buffers:":
			buffers = bytes
		case "Cached:":
			cached = bytes
		}
	}
	if !hasAvail {
		available = memFree + buffers + cached
	}
	return total, available
}

// ParseProcStatCPU 解析 /proc/stat 中的汇总 cpu 行。
func ParseProcStatCPU(r io.Reader) (CPUSample, bool) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return CPUSample{}, false
		}
		var total, idle uint64
		for i := 1; i < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				continue
			}
			total += v
			// 第 4 列 idle，第 5 列 iowait
			if i == 4 || i == 5 {
				idle += v
			}
		}
		return CPUSample{Total: total, Idle: idle}, true
	}
	return CPUSample{}, false
}

// CalcCPUPct 根据两次 /proc/stat 采样计算 CPU 使用率（0~100）。
func CalcCPUPct(prev, cur CPUSample) float64 {
	if cur.Total <= prev.Total {
		return 0
	}
	totalDelta := cur.Total - prev.Total
	var idleDelta uint64
	if cur.Idle >= prev.Idle {
		idleDelta = cur.Idle - prev.Idle
	}
	if idleDelta >= totalDelta {
		return 0
	}
	return float64(totalDelta-idleDelta) / float64(totalDelta) * 100
}

// ParseProcNetDev 解析 /proc/net/dev，排除回环与常见虚拟网卡，汇总收发字节数。
func ParseProcNetDev(r io.Reader) (rxTotal, txTotal uint64) {
	sc := bufio.NewScanner(r)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		if lineNum <= 2 {
			continue
		}
		line := sc.Text()
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if isIgnoredIface(iface) {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 10 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 == nil && err2 == nil {
			rxTotal += rx
			txTotal += tx
		}
	}
	return rxTotal, txTotal
}

func isIgnoredIface(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	for _, prefix := range []string{"docker", "veth", "br-", "virbr", "tun", "wg"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
