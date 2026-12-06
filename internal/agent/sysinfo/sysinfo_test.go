package sysinfo_test

import (
	"math"
	"strings"
	"testing"

	"zproxy/internal/agent/sysinfo"
)

func TestParseOSRelease(t *testing.T) {
	sample := `
NAME="Debian GNU/Linux"
VERSION_ID="12"
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
ID=debian
`
	if got := sysinfo.ParseOSRelease(strings.NewReader(sample)); got != "Debian GNU/Linux 12 (bookworm)" {
		t.Fatalf("ParseOSRelease = %q", got)
	}

	if got := sysinfo.ParseOSRelease(strings.NewReader("ID=alpine\n")); got != "Linux" {
		t.Fatalf("fallback ParseOSRelease = %q, want Linux", got)
	}
}

func TestParseMemInfo(t *testing.T) {
	sample := `
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
Buffers:          512000 kB
Cached:          4096000 kB
`
	total, avail := sysinfo.ParseMemInfo(strings.NewReader(sample))
	if total != 16384000*1024 || avail != 8192000*1024 {
		t.Fatalf("ParseMemInfo = (%d, %d), want (%d, %d)", total, avail, 16384000*1024, 8192000*1024)
	}

	// 无 MemAvailable 时回退到 MemFree + Buffers + Cached
	sampleLegacy := `
MemTotal:       4000 kB
MemFree:        1000 kB
Buffers:         500 kB
Cached:          500 kB
`
	total2, avail2 := sysinfo.ParseMemInfo(strings.NewReader(sampleLegacy))
	if total2 != 4000*1024 || avail2 != 2000*1024 {
		t.Fatalf("legacy ParseMemInfo = (%d, %d), want (%d, %d)", total2, avail2, 4000*1024, 2000*1024)
	}
}

func TestParseProcStatCPUAndCalcPct(t *testing.T) {
	s1 := `cpu  1000 100 200 7000 100 0 0 0 0 0
cpu0 500 50 100 3500 50 0 0 0 0 0
`
	s2 := `cpu  1250 100 350 7500 200 0 0 0 0 0
cpu0 625 50 175 3750 100 0 0 0 0 0
`
	c1, ok1 := sysinfo.ParseProcStatCPU(strings.NewReader(s1))
	c2, ok2 := sysinfo.ParseProcStatCPU(strings.NewReader(s2))
	if !ok1 || !ok2 {
		t.Fatalf("ParseProcStatCPU failed: ok1=%v ok2=%v", ok1, ok2)
	}
	// total1 = 8400, idle1 = 7100; total2 = 9400, idle2 = 7700
	// totalDelta = 1000, idleDelta = 600 -> busy = 400 -> 40.0%
	pct := sysinfo.CalcCPUPct(c1, c2)
	if math.Abs(pct-40.0) > 1e-6 {
		t.Fatalf("CalcCPUPct = %f, want 40.0", pct)
	}
	// 相同采样返回 0
	if got := sysinfo.CalcCPUPct(c2, c2); got != 0 {
		t.Fatalf("same sample CalcCPUPct = %f, want 0", got)
	}
}

func TestParseProcNetDevFiltersVirtualIfaces(t *testing.T) {
	sample := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999   1000    0    0    0     0          0         0  9999999   1000    0    0    0     0       0          0
  eth0: 1000000    500    0    0    0     0          0         0  2000000    600    0    0    0     0       0          0
  ens3:  500000    200    0    0    0     0          0         0   300000    100    0    0    0     0       0          0
docker0: 888888    100    0    0    0     0          0         0   888888    100    0    0    0     0       0          0
veth12a: 777777    100    0    0    0     0          0         0   777777    100    0    0    0     0       0          0
br-abcd: 666666    100    0    0    0     0          0         0   666666    100    0    0    0     0       0          0
virbr0:  555555    100    0    0    0     0          0         0   555555    100    0    0    0     0       0          0
  tun0:  444444    100    0    0    0     0          0         0   444444    100    0    0    0     0       0          0
   wg0:  333333    100    0    0    0     0          0         0   333333    100    0    0    0     0       0          0
`
	rx, tx := sysinfo.ParseProcNetDev(strings.NewReader(sample))
	if rx != 1500000 || tx != 2300000 {
		t.Fatalf("ParseProcNetDev = (rx=%d, tx=%d), want (1500000, 2300000)", rx, tx)
	}
}
