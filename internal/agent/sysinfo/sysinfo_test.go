package sysinfo_test

import (
	"math"
	"strings"
	"testing"
	"time"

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

func TestSamplerMinInterval(t *testing.T) {
	curTime := time.Unix(1_700_000_000, 0)
	cpu := sysinfo.CPUSample{Total: 1000, Idle: 800}
	var rx, tx uint64 = 10_000, 20_000

	s := sysinfo.NewSamplerWithDeps(
		func() time.Time { return curTime },
		func() (sysinfo.CPUSample, bool) { return cpu, true },
		func() (uint64, uint64, bool) { return rx, tx, true },
	)

	// 10ms 后采样：不足 1 秒，不计算 CPU% 和速率，也不更新基线，结果仍为 0
	curTime = curTime.Add(10 * time.Millisecond)
	cpu = sysinfo.CPUSample{Total: 1003, Idle: 801}
	rx, tx = 12_000, 22_000
	hb1 := s.Sample(1)
	if hb1.CPUPct != 0 || hb1.NetRxBps != 0 || hb1.NetTxBps != 0 {
		t.Fatalf("expected 0 within 10ms window, got cpu=%f rxBps=%d txBps=%d", hb1.CPUPct, hb1.NetRxBps, hb1.NetTxBps)
	}
	if hb1.NetRxTotal != 12_000 || hb1.NetTxTotal != 22_000 {
		t.Fatalf("expected totals updated, got rx=%d tx=%d", hb1.NetRxTotal, hb1.NetTxTotal)
	}

	// 再过 2 秒（距初始基线 2.01 秒，但设为整 2 秒方便断言）
	curTime = time.Unix(1_700_000_000, 0).Add(2 * time.Second)
	cpu = sysinfo.CPUSample{Total: 2000, Idle: 1300} // totalDelta=1000, idleDelta=500 -> 50%
	rx, tx = 14_000, 30_000                          // rxDelta=4000/2s=2000, txDelta=10000/2s=5000
	hb2 := s.Sample(1)
	if math.Abs(hb2.CPUPct-50.0) > 1e-6 {
		t.Fatalf("expected 50%% CPU, got %f", hb2.CPUPct)
	}
	if hb2.NetRxBps != 2000 || hb2.NetTxBps != 5000 {
		t.Fatalf("expected rxBps=2000 txBps=5000, got rxBps=%d txBps=%d", hb2.NetRxBps, hb2.NetTxBps)
	}

	// 紧接着 10ms 后再次采样：沿用上一次有效值
	curTime = curTime.Add(10 * time.Millisecond)
	hb3 := s.Sample(1)
	if math.Abs(hb3.CPUPct-50.0) > 1e-6 || hb3.NetRxBps != 2000 || hb3.NetTxBps != 5000 {
		t.Fatalf("expected previous valid values reused, got cpu=%f rx=%d tx=%d", hb3.CPUPct, hb3.NetRxBps, hb3.NetTxBps)
	}
}
