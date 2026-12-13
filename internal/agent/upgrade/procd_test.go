package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProcdSwitchoverAndConfirm(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "0")
	t.Setenv("ZPROXY_PROCD", "1")

	dir := t.TempDir()
	binPath := filepath.Join(dir, "zproxy-agent")
	newBin := filepath.Join(dir, "zproxy-agent.dl")
	if err := os.WriteFile(binPath, []byte("old-procd-bin"), 0o755); err != nil {
		t.Fatalf("write old bin: %v", err)
	}
	newBytes := []byte("new-procd-bin")
	if err := os.WriteFile(newBin, newBytes, 0o755); err != nil {
		t.Fatalf("write new bin: %v", err)
	}
	sum := sha256.Sum256(newBytes)
	newSHA := hex.EncodeToString(sum[:])

	var switched, prepared, stopped, flushed bool
	u := NewUpgrader(Config{
		DataDir:        dir,
		BinPath:        binPath,
		CurrentVersion: "1.0.0",
		DrainTimeout:   2 * time.Second,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Hooks: Hooks{
			PrepareSwitchover: func() { prepared = true },
			StopAccepting:     func() { stopped = true },
			FlushTraffic:      func() error { flushed = true; return nil },
		},
	})

	err := u.SwitchoverWithMeta(context.Background(), newBin, "1.0.1", SwitchoverMeta{
		UpgradeID:    42,
		TaskUID:      "uid-procd-1",
		DBInstanceID: "db-1",
	}, func() { switched = true })
	if err != nil {
		t.Fatalf("procd SwitchoverWithMeta failed: %v", err)
	}
	if !switched || !prepared || !stopped || !flushed {
		t.Fatalf("expected all hooks called: switched=%v prepared=%v stopped=%v flushed=%v", switched, prepared, stopped, flushed)
	}
	gotBin, err := os.ReadFile(binPath)
	if err != nil || string(gotBin) != "new-procd-bin" {
		t.Fatalf("expected new binary installed, got %q err=%v", string(gotBin), err)
	}
	gotPrev, err := os.ReadFile(binPath + ".prev")
	if err != nil || string(gotPrev) != "old-procd-bin" {
		t.Fatalf("expected .prev backup preserved, got %q err=%v", string(gotPrev), err)
	}
	st, ok, err := LoadState(dir)
	if err != nil || !ok {
		t.Fatalf("LoadState: ok=%v err=%v", ok, err)
	}
	if st.Mode != "procd" || st.Phase != PhaseUnconfirmed || st.TargetSHA256 != newSHA {
		t.Fatalf("unexpected state: %+v", st)
	}

	// 新进程由 procd 拉起（无继承 env），持续运行满观察窗后应能正确确认
	procStart := st.SwitchedTime().Add(2 * time.Second)
	okConfirm, remaining := EvaluateConfirm(st, ConfirmIdentity{
		Version:        "1.0.1",
		BinarySHA256:   newSHA,
		ProcessStartAt: procStart,
		Now:            procStart.Add(6 * time.Minute),
		Window:         5 * time.Minute,
	})
	if !okConfirm || remaining != 0 {
		t.Fatalf("expected procd confirmMatchesProcess=true, got ok=%v remaining=%v", okConfirm, remaining)
	}
}

func TestProcdFlushTrafficFailureReturnsPostSwitchoverError(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "0")
	t.Setenv("ZPROXY_PROCD", "1")

	dir := t.TempDir()
	binPath := filepath.Join(dir, "zproxy-agent")
	newBin := filepath.Join(dir, "zproxy-agent.dl")
	_ = os.WriteFile(binPath, []byte("old-procd"), 0o755)
	_ = os.WriteFile(newBin, []byte("new-procd"), 0o755)

	u := NewUpgrader(Config{
		DataDir:        dir,
		BinPath:        binPath,
		CurrentVersion: "1.0.0",
		DrainTimeout:   2 * time.Second,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Hooks: Hooks{
			FlushTraffic: func() error { return errors.New("disk full") },
		},
	})

	err := u.SwitchoverWithMeta(context.Background(), newBin, "1.0.1", SwitchoverMeta{UpgradeID: 7}, nil)
	var postErr *PostSwitchoverError
	if !errors.As(err, &postErr) {
		t.Fatalf("expected *PostSwitchoverError, got %T (%v)", err, err)
	}
	if postErr.Mode != "procd" {
		t.Fatalf("expected Mode=procd, got %q", postErr.Mode)
	}
}

func TestProcdStartupRollbackAndDiscoverBinPath(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "zproxy-agent")
	prevPath := binPath + ".prev"
	_ = os.WriteFile(binPath, []byte("broken-new"), 0o755)
	_ = os.WriteFile(prevPath, []byte("good-old"), 0o755)

	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	if err := MarkUnconfirmed(dir, State{
		TargetVersion: "1.0.1",
		PrevVersion:   "1.0.0",
		BinPath:       binPath,
		PrevBinPath:   prevPath,
		Mode:          "procd",
		SwitchedAt:    t0.Unix(),
	}); err != nil {
		t.Fatalf("MarkUnconfirmed: %v", err)
	}

	// 首次启动只记录 BootAttempts=1
	rolled, _, err := CheckOpenRCStartupRollback(dir, binPath, t0.Add(2*time.Second), 5*time.Minute, 60*time.Second)
	if err != nil || rolled {
		t.Fatalf("first boot should not roll back: rolled=%v err=%v", rolled, err)
	}
	// 5 秒后迅速崩溃重启应触发回滚，且消息带 procd 标识
	rolled, st, err := CheckOpenRCStartupRollback(dir, binPath, t0.Add(7*time.Second), 5*time.Minute, 60*time.Second)
	if err != nil || !rolled {
		t.Fatalf("quick crash should roll back: rolled=%v err=%v", rolled, err)
	}
	if !strings.Contains(st.Message, "rolled_back(procd)") {
		t.Fatalf("expected rolled_back(procd) message, got %q", st.Message)
	}
	gotBin, _ := os.ReadFile(binPath)
	if string(gotBin) != "good-old" {
		t.Fatalf("expected binary rolled back to good-old, got %q", string(gotBin))
	}

	// 验证 DiscoverCanonicalBinPath 能解析 procd 脚本中的 PROG=
	procdScript := filepath.Join(dir, "zproxy-agent.procd")
	_ = os.WriteFile(procdScript, []byte("#!/bin/sh /etc/rc.common\nUSE_PROCD=1\nPROG=\"/usr/local/bin/zproxy-agent\"\n"), 0o755)
	if got := DiscoverCanonicalBinPath([]string{filepath.Join(dir, "missing.service")}, procdScript, "/fallback"); got != "/usr/local/bin/zproxy-agent" {
		t.Fatalf("DiscoverCanonicalBinPath(procd) = %q, want /usr/local/bin/zproxy-agent", got)
	}
}
