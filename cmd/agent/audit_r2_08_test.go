package main

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/upgrade"
)

func TestR208ConfirmLoopOldProcessCannotConfirmNewUpgrade(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	if err := upgrade.MarkUnconfirmed(dir, upgrade.State{
		UpgradeID:      201,
		Generation:     "gen-new-201",
		TargetVersion:  "v2.0.0",
		PrevVersion:    "v1.0.0",
		SwitchedAt:     now.Unix(),
		SwitchedAtNano: now.UnixNano(),
		ReadyAtNano:    now.UnixNano(),
		TargetSHA256:   strings.Repeat("1", 64),
		PrevSHA256:     strings.Repeat("2", 64),
		Mode:           "systemd",
	}); err != nil {
		t.Fatal(err)
	}

	var confirmedCalls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 模拟正在排空的旧进程调用确认循环：绝不得确认新进程的升级
	runUpgradeConfirmLoop(
		ctx,
		dir,
		upgrade.ConfirmIdentity{
			IsUpgradeChild: false,
			UpgradeID:      0,
			Generation:     "",
			Version:        "v1.0.0",
			BinarySHA256:   strings.Repeat("2", 64),
			ProcessStartAt: now.Add(-10 * time.Minute),
		},
		20*time.Millisecond,
		func(upgrade.State) { confirmedCalls.Add(1) },
		nil,
		slog.Default(),
	)

	if confirmedCalls.Load() != 0 {
		t.Fatalf("old process must not trigger onConfirmed")
	}
	st, ok, err := upgrade.LoadState(dir)
	if err != nil || !ok || st.Phase != upgrade.PhaseUnconfirmed {
		t.Fatalf("state must remain unconfirmed after old process attempt, got ok=%v st=%+v err=%v", ok, st, err)
	}
}

func TestR208ConfirmLoopNewProcessWaitsFromReadyTimeAndConfirms(t *testing.T) {
	dir := t.TempDir()
	readyAt := time.Now().Add(80 * time.Millisecond)
	if err := upgrade.MarkUnconfirmed(dir, upgrade.State{
		UpgradeID:      202,
		Generation:     "gen-new-202",
		TargetVersion:  "v2.0.0",
		PrevVersion:    "v1.0.0",
		SwitchedAt:     readyAt.Unix(),
		SwitchedAtNano: readyAt.UnixNano(),
		ReadyAtNano:    readyAt.UnixNano(),
		TargetSHA256:   strings.Repeat("3", 64),
		PrevSHA256:     strings.Repeat("4", 64),
		Mode:           "systemd",
	}); err != nil {
		t.Fatal(err)
	}

	var confirmedID atomic.Int64
	var confirmedAt atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	window := 100 * time.Millisecond
	runUpgradeConfirmLoop(
		ctx,
		dir,
		upgrade.ConfirmIdentity{
			IsUpgradeChild: true,
			UpgradeID:      202,
			Generation:     "gen-new-202",
			Version:        "v2.0.0",
			BinarySHA256:   strings.Repeat("3", 64),
			ProcessStartAt: time.Now().Add(-5 * time.Second), // 即使进程更早启动，仍须从 readyAt 起算观察期
		},
		window,
		func(st upgrade.State) {
			confirmedID.Store(st.UpgradeID)
			confirmedAt.Store(time.Now().UnixNano())
		},
		nil,
		slog.Default(),
	)

	if confirmedID.Load() != 202 {
		t.Fatalf("expected confirmed upgrade_id=202, got %d", confirmedID.Load())
	}
	gotAt := time.Unix(0, confirmedAt.Load())
	if gotAt.Before(readyAt.Add(window)) {
		t.Fatalf("confirmed too early: got %v, want >= %v", gotAt, readyAt.Add(window))
	}
}
