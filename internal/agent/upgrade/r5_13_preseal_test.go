package upgrade

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestR5_13_PreSwitchoverTrafficSealFailureBlocksSwitchover 验证 R5-13：
// 无论是 systemd 还是 OpenRC 升级路径，提交前的流量预封账（PrepareTrafficSwitchover）失败时，
// 必须直接阻断本次切换：不得替换磁盘二进制，不得调用 PrepareSwitchover/StopAccepting/FlushTraffic。
func TestR5_13_PreSwitchoverTrafficSealFailureBlocksSwitchover(t *testing.T) {
	for _, mode := range []string{"systemd", "openrc"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "openrc" {
				t.Setenv("ZPROXY_OPENRC", "1")
			} else {
				t.Setenv("ZPROXY_OPENRC", "0")
			}

			dir := t.TempDir()
			binPath := filepath.Join(dir, "zproxy-agent")
			newBinPath := filepath.Join(dir, "zproxy-agent.new")
			oldContent := []byte("#!/bin/sh\necho old\n")
			newContent := []byte("#!/bin/sh\nprintf 'READY\\n' >&3\nsleep 1\nexit 0\n")
			if err := os.WriteFile(binPath, oldContent, 0o755); err != nil {
				t.Fatalf("write old bin: %v", err)
			}
			if err := os.WriteFile(newBinPath, newContent, 0o755); err != nil {
				t.Fatalf("write new bin: %v", err)
			}

			sealErr := errors.New("disk full during pre-switchover seal")
			var prepared, stopped, flushed, switched bool
			u := NewUpgrader(Config{
				DataDir:        dir,
				BinPath:        binPath,
				CurrentVersion: "0.0.19",
				DrainTimeout:   2 * time.Second,
				ReadyTimeout:   5 * time.Second,
				Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
				Hooks: Hooks{
					PrepareTrafficSwitchover: func() error { return sealErr },
					PrepareSwitchover:        func() { prepared = true },
					StopAccepting:            func() { stopped = true },
					ActiveConns:              func() int { return 0 },
					FlushTraffic:             func() error { flushed = true; return nil },
				},
			})

			err := u.SwitchoverWithMeta(context.Background(), newBinPath, "0.0.20", SwitchoverMeta{UpgradeID: 77}, func() { switched = true })
			if !errors.Is(err, sealErr) {
				t.Fatalf("R5-13(%s): expected pre-switchover seal error to block switchover, got %v", mode, err)
			}
			if prepared || stopped || flushed || switched {
				t.Fatalf("R5-13(%s): switchover must abort before detach/install/drain: prepared=%v stopped=%v flushed=%v switched=%v",
					mode, prepared, stopped, flushed, switched)
			}
			gotBin, rerr := os.ReadFile(binPath)
			if rerr != nil {
				t.Fatalf("read bin after aborted switchover: %v", rerr)
			}
			if string(gotBin) != string(oldContent) {
				t.Fatalf("R5-13(%s): old binary must NOT be replaced when pre-switchover seal fails", mode)
			}
		})
	}
}
