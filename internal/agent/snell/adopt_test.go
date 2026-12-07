package snell

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

func TestSnellDetachAdoptAndNormalCloseCleanup(t *testing.T) {
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "fake-snell-v6")
	script := "#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	runner := &fakeNFTRunner{}
	runner.setCountersJSON(`{"nftables":[]}`)
	nm := nft.NewWithRunner(runner, nil)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	s6, _ := json.Marshal(wire.SnellSettings{Version: 6, Mode: "default", PortRangeStart: 30500, PortRangeEnd: 30505})
	specV1 := []wire.InboundSpec{{
		Tag:      "snell-up",
		Protocol: wire.ProtoSnell,
		Listen:   "::",
		Settings: s6,
		Users:    []wire.UserCred{{ID: 1, Name: "u1", PSK: "psk-v1", Port: 30500}},
	}}

	mgr1 := NewManager(tmpDir, BinPaths{V6: fakeBin}, nm, stats.New(), log)
	fatals, _ := mgr1.Apply(ctx, specV1)
	if len(fatals) != 0 {
		t.Fatalf("mgr1 apply: %+v", fatals)
	}

	waitPID := func(m *Manager) int {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			m.mu.Lock()
			p := m.procs[procKey{tag: "snell-up", userID: 1}]
			m.mu.Unlock()
			if p != nil && p.PID() > 0 {
				return p.PID()
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("snell proc did not start")
		return 0
	}
	pid1 := waitPID(mgr1)

	// 1. 升级交接 Detach：子进程不得被杀死
	mgr1.Detach()
	if !pidAlive(pid1) {
		t.Fatalf("expected snell pid %d to survive Detach()", pid1)
	}

	// 2. 新 Agent 相同配置 Apply：应认领同一 PID，不重启
	mgr2 := NewManager(tmpDir, BinPaths{V6: fakeBin}, nm, stats.New(), log)
	fatals, _ = mgr2.Apply(ctx, specV1)
	if len(fatals) != 0 {
		t.Fatalf("mgr2 apply: %+v", fatals)
	}
	pid2 := waitPID(mgr2)
	if pid2 != pid1 {
		t.Fatalf("expected mgr2 to adopt pid %d, got %d", pid1, pid2)
	}

	// 3. 再次 Detach，新 Agent 变更配置 Apply：应停止旧 PID 并拉起新 PID
	mgr2.Detach()
	specV2 := []wire.InboundSpec{{
		Tag:      "snell-up",
		Protocol: wire.ProtoSnell,
		Listen:   "::",
		Settings: s6,
		Users:    []wire.UserCred{{ID: 1, Name: "u1", PSK: "psk-v2-changed", Port: 30500}},
	}}
	mgr3 := NewManager(tmpDir, BinPaths{V6: fakeBin}, nm, stats.New(), log)
	fatals, _ = mgr3.Apply(ctx, specV2)
	if len(fatals) != 0 {
		t.Fatalf("mgr3 apply: %+v", fatals)
	}
	pid3 := waitPID(mgr3)
	if pid3 == pid1 {
		t.Fatalf("expected new pid after config change, still %d", pid3)
	}

	// 4. 正常停止 Close()（模拟 systemctl stop / SIGTERM）：必须彻底杀掉子进程，不留孤儿
	mgr3.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && pidAlive(pid3) {
		time.Sleep(50 * time.Millisecond)
	}
	if pidAlive(pid3) {
		t.Fatalf("snell pid %d survived Close() (orphan leaked)", pid3)
	}
}
