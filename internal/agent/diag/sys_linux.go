//go:build linux

package diag

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"

	"zproxy/internal/agent/sysinfo"
)

func defaultStatFS(path string) (FSStat, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return FSStat{}, err
	}
	bsize := uint64(st.Bsize)
	return FSStat{
		TotalBytes: st.Blocks * bsize,
		AvailBytes: st.Bavail * bsize,
		TotalFiles: st.Files,
		FreeFiles:  st.Ffree,
	}, nil
}

func defaultReadMem() (MemStat, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return MemStat{}, err
	}
	defer f.Close()
	total, avail := sysinfo.ParseMemInfo(f)
	return MemStat{
		TotalBytes:     total,
		AvailableBytes: avail,
	}, nil
}

func defaultListListeningPorts() (ListeningPorts, error) {
	lp := ListeningPorts{
		TCP: make(map[int]bool),
		UDP: make(map[int]bool),
	}
	parseProcNet("/proc/net/tcp", "0A", lp.TCP)
	parseProcNet("/proc/net/tcp6", "0A", lp.TCP)
	parseProcNet("/proc/net/udp", "07", lp.UDP)
	parseProcNet("/proc/net/udp6", "07", lp.UDP)
	return lp, nil
}

func parseProcNet(path, wantState string, out map[int]bool) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		if wantState != "" && !strings.EqualFold(fields[3], wantState) {
			continue
		}
		local := fields[1]
		idx := strings.LastIndexByte(local, ':')
		if idx < 0 || idx+1 >= len(local) {
			continue
		}
		port, err := strconv.ParseInt(local[idx+1:], 16, 32)
		if err == nil && port > 0 {
			out[int(port)] = true
		}
	}
}
