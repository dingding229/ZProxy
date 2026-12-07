package snell

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

type fakeNFTRunner struct {
	mu      sync.Mutex
	calls   []string
	stdout  []byte
	failErr error
}

func (f *fakeNFTRunner) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if stdin != "" {
		f.calls = append(f.calls, stdin)
	}
	if f.failErr != nil {
		return nil, f.failErr
	}
	return append([]byte(nil), f.stdout...), nil
}

func (f *fakeNFTRunner) setCountersJSON(s string) {
	f.mu.Lock()
	f.stdout = []byte(s)
	f.mu.Unlock()
}

func TestRenderConfigAndRedactPSK(t *testing.T) {
	c5 := RenderConfig("::", 30100, "secret-psk-v5", wire.SnellSettings{
		Version: 5,
		Obfs:    "http",
		IPv6:    false,
	})
	for _, want := range []string{"[snell-server]", "listen = 0.0.0.0:30100", "psk = secret-psk-v5", "ipv6 = false", "obfs = http"} {
		if !strings.Contains(c5, want) {
			t.Fatalf("v5 config missing %q:\n%s", want, c5)
		}
	}
	if strings.Contains(c5, "mode =") {
		t.Fatalf("v5 config should not contain mode:\n%s", c5)
	}

	c6 := RenderConfig("::", 30101, "secret-psk-v6", wire.SnellSettings{
		Version: 6,
		Mode:    "unshaped",
		IPv6:    true,
	})
	for _, want := range []string{"[snell-server]", "listen = [::]:30101", "psk = secret-psk-v6", "ipv6 = true", "mode = unshaped"} {
		if !strings.Contains(c6, want) {
			t.Fatalf("v6 config missing %q:\n%s", want, c6)
		}
	}
	if strings.Contains(c6, "obfs =") {
		t.Fatalf("v6 config should not contain obfs:\n%s", c6)
	}

	redacted := RedactPSK("loaded psk=secret-psk-v6 ok", "secret-psk-v6")
	if strings.Contains(redacted, "secret-psk-v6") || !strings.Contains(redacted, "***") {
		t.Fatalf("RedactPSK failed: %q", redacted)
	}
}

func TestNextBackoff(t *testing.T) {
	seq := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 60 * time.Second, 60 * time.Second}
	cur := seq[0]
	for i := 1; i < len(seq); i++ {
		cur = nextBackoff(cur, 60*time.Second)
		if cur != seq[i] {
			t.Fatalf("step %d: got %v, want %v", i, cur, seq[i])
		}
	}
}

func TestComputeCounterDeltaResetAndNormal(t *testing.T) {
	// 首次采样
	up, down := computeCounterDelta(nft.PortCounter{}, nft.PortCounter{Port: 30100, UpBytes: 100, DownBytes: 200}, false)
	if up != 100 || down != 200 {
		t.Fatalf("initial delta = (%d,%d), want (100,200)", up, down)
	}
	// 正常累加
	up, down = computeCounterDelta(
		nft.PortCounter{Port: 30100, UpBytes: 100, DownBytes: 200},
		nft.PortCounter{Port: 30100, UpBytes: 350, DownBytes: 500},
		true,
	)
	if up != 250 || down != 300 {
		t.Fatalf("normal delta = (%d,%d), want (250,300)", up, down)
	}
	// 计数器重置（cur < prev）不得产生负数或重复计数
	up, down = computeCounterDelta(
		nft.PortCounter{Port: 30100, UpBytes: 350, DownBytes: 500},
		nft.PortCounter{Port: 30100, UpBytes: 40, DownBytes: 80},
		true,
	)
	if up != 40 || down != 80 {
		t.Fatalf("reset delta = (%d,%d), want (40,80)", up, down)
	}
}

func TestManagerDiffUpdateBackoffAndTrafficCollection(t *testing.T) {
	tmpDir := t.TempDir()
	// 构造一个假 snell-server 脚本：收到 SIGTERM 立即退出，平时 sleep
	fakeBin := filepath.Join(tmpDir, "fake-snell-v6")
	script := "#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}

	runner := &fakeNFTRunner{}
	runner.setCountersJSON(`{"nftables":[]}`)
	nm := nft.NewWithRunner(runner, nil)
	st := stats.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	mgr := NewManager(tmpDir, BinPaths{V5: "/nonexistent/v5", V6: fakeBin}, nm, st, log)
	defer mgr.Close()

	ctx := context.Background()
	s6, _ := json.Marshal(wire.SnellSettings{Version: 6, Mode: "default", PortRangeStart: 30100, PortRangeEnd: 30105})

	// 1. 启动两个用户
	fatals, warns := mgr.Apply(ctx, []wire.InboundSpec{{
		Tag:      "snell-a",
		Protocol: wire.ProtoSnell,
		Listen:   "::",
		Settings: s6,
		Users: []wire.UserCred{
			{ID: 1, Name: "u1", PSK: "psk-1", Port: 30100},
			{ID: 2, Name: "u2", PSK: "psk-2", Port: 30101},
		},
	}})
	if len(fatals) != 0 || len(warns) != 0 {
		t.Fatalf("unexpected errors: fatals=%+v warns=%+v", fatals, warns)
	}

	// 等待两个进程拿到 PID
	waitPID := func(uid int64) int {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			mgr.mu.Lock()
			p := mgr.procs[procKey{tag: "snell-a", userID: uid}]
			mgr.mu.Unlock()
			if p != nil && p.PID() > 0 {
				return p.PID()
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("user %d proc did not start", uid)
		return 0
	}
	pid1Before := waitPID(1)
	pid2Before := waitPID(2)

	// 验证配置文件权限 0600
	fi, err := os.Stat(filepath.Join(tmpDir, "snell", "snell-a", "user-1.conf"))
	if err != nil {
		t.Fatalf("stat user-1.conf: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("user-1.conf perm = %o, want 0600", fi.Mode().Perm())
	}

	// 2. 差异更新：仅修改 u1 的 PSK，u1 应重启（PID 变化），u2 PID 保持不变
	fatals, warns = mgr.Apply(ctx, []wire.InboundSpec{{
		Tag:      "snell-a",
		Protocol: wire.ProtoSnell,
		Listen:   "::",
		Settings: s6,
		Users: []wire.UserCred{
			{ID: 1, Name: "u1", PSK: "psk-1-new", Port: 30100},
			{ID: 2, Name: "u2", PSK: "psk-2", Port: 30101},
		},
	}})
	if len(fatals) != 0 || len(warns) != 0 {
		t.Fatalf("diff update errors: fatals=%+v warns=%+v", fatals, warns)
	}
	pid1After := waitPID(1)
	pid2After := waitPID(2)
	if pid1After == pid1Before {
		t.Fatalf("expected u1 to restart with new PID, still %d", pid1After)
	}
	if pid2After != pid2Before {
		t.Fatalf("expected u2 PID to stay %d, changed to %d", pid2Before, pid2After)
	}

	// 3. 模拟 nft 计数器增长并采集流量
	runner.setCountersJSON(`{
		"nftables": [
			{"counter": {"family": "inet", "table": "zproxy", "name": "snell_in_30100", "bytes": 1000}},
			{"counter": {"family": "inet", "table": "zproxy", "name": "snell_out_30100", "bytes": 5000}},
			{"counter": {"family": "inet", "table": "zproxy", "name": "snell_in_30101", "bytes": 200}},
			{"counter": {"family": "inet", "table": "zproxy", "name": "snell_out_30101", "bytes": 800}}
		]
	}`)
	mgr.CollectTraffic(ctx)
	items := st.Snapshot()
	byUID := map[int64]stats.Item{}
	for _, it := range items {
		byUID[it.UserID] = it
	}
	if byUID[1].Up != 1000 || byUID[1].Down != 5000 || byUID[2].Up != 200 || byUID[2].Down != 800 {
		t.Fatalf("unexpected traffic snapshot: %+v", byUID)
	}

	// 4. 缺少二进制的 v5 入站应返回 fatalErr，不影响已有 v6 入站
	s5, _ := json.Marshal(wire.SnellSettings{Version: 5, Obfs: "off", PortRangeStart: 30200, PortRangeEnd: 30205})
	fatals, _ = mgr.Apply(ctx, []wire.InboundSpec{
		{Tag: "snell-a", Protocol: wire.ProtoSnell, Listen: "::", Settings: s6, Users: []wire.UserCred{{ID: 2, Name: "u2", PSK: "psk-2", Port: 30101}}},
		{Tag: "snell-v5-missing", Protocol: wire.ProtoSnell, Listen: "::", Settings: s5, Users: []wire.UserCred{{ID: 2, Name: "u2", PSK: "psk-2", Port: 30200}}},
	})
	if len(fatals) != 1 || fatals[0].Tag != "snell-v5-missing" {
		t.Fatalf("expected fatal error for missing v5 binary, got %+v", fatals)
	}
	if waitPID(2) != pid2Before {
		t.Fatalf("v6 u2 should stay unaffected")
	}

	// 5. nft 权限不足时返回 warning，不阻断入站
	runner.failErr = nft.ErrNoPermission
	fatals, warns = mgr.Apply(ctx, []wire.InboundSpec{
		{Tag: "snell-a", Protocol: wire.ProtoSnell, Listen: "::", Settings: s6, Users: []wire.UserCred{{ID: 2, Name: "u2", PSK: "psk-2", Port: 30101}}},
	})
	if len(fatals) != 0 || len(warns) != 1 || warns[0].Tag != "snell-a" {
		t.Fatalf("expected 1 nft warning and 0 fatals, got fatals=%+v warns=%+v", fatals, warns)
	}
}
