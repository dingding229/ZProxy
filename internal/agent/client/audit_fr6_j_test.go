package client

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestFR6R602RealChildReadyAndOpenRCInstalledResultsAdvanceBoundTasks(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr6-r602.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-r602", "127.0.0.1", "hash-r602")
	if err != nil {
		t.Fatal(err)
	}
	curInst := st.CurrentDBInstanceID()

	// 1. 子进程 ready：使用真实 RunningBinarySHA256 + buildChildReadyUpgradeResult 送入主控事务，逐阶段读库断言
	runningSHA, err := upgrade.RunningBinarySHA256()
	if err != nil || runningSHA == "" {
		t.Fatalf("RunningBinarySHA256 failed: sha=%q err=%v", runningSHA, err)
	}
	rec1, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.4.0", store.UpgradeStateConnected, "connected",
		"uid-r602-child", curInst, runningSHA,
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv(upgrade.EnvUpgradeID, strconv.FormatInt(rec1.ID, 10))
	t.Setenv(upgrade.EnvUpgradeTaskUID, rec1.TaskUID)
	t.Setenv(upgrade.EnvUpgradeDBInstanceID, curInst)
	t.Setenv(upgrade.EnvUpgradeGeneration, "gen-r602-child")

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	childClient := New(&config.Config{DataDir: t.TempDir()}, logger, WithAgentVersion("1.4.0"))
	readyRes := childClient.buildChildReadyUpgradeResult()
	if readyRes.BinarySHA256 == "" || !strings.EqualFold(readyRes.BinarySHA256, runningSHA) {
		t.Fatalf("R6-02: child ready missing running binary sha256: %+v", readyRes)
	}

	trReady, err := st.TransitionAgentUpgradeStateTx(ctx, store.UpgradeTransitionInput{
		UpgradeID:       readyRes.UpgradeID,
		TaskUID:         readyRes.TaskUID,
		DBInstanceID:    readyRes.DBInstanceID,
		NodeID:          node.ID,
		Version:         readyRes.Version,
		Phase:           readyRes.Phase,
		TargetState:     store.UpgradeStateReady,
		Message:         "new agent ready",
		Finished:        false,
		BinarySHA256:    readyRes.BinarySHA256,
		Generation:      readyRes.Generation,
		CurrentDBInstID: curInst,
	})
	if err != nil || trReady.Status != store.UpgradeTransitionApplied {
		t.Fatalf("R6-02: real child ready must be accepted by master, status=%s reason=%q err=%v", trReady.Status, trReady.RejectReason, err)
	}
	got1, _ := st.GetAgentUpgradeByID(ctx, rec1.ID)
	if got1.State != store.UpgradeStateReady || got1.Generation != "gen-r602-child" {
		t.Fatalf("R6-02: expected DB ready + bound generation, got %+v", got1)
	}
	// 收尾 rec1 释放槽位
	if err := st.UpdateAgentUpgradeState(ctx, rec1.ID, store.UpgradeStateSucceeded, "done", true); err != nil {
		t.Fatal(err)
	}

	// 2. OpenRC 父进程 installed：真实落盘 state.json 后调用 buildOpenRCInstalledUpgradeResult 送入主控事务，读库断言
	openrcSHA := strings.Repeat("e", 64)
	rec2, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.4.1", store.UpgradeStateDownloading, "dispatched",
		"uid-r602-openrc", curInst, openrcSHA,
	)
	if err != nil {
		t.Fatal(err)
	}
	openrcDataDir := t.TempDir()
	if err := upgrade.MarkUnconfirmed(openrcDataDir, upgrade.State{
		UpgradeID:     rec2.ID,
		TaskUID:       rec2.TaskUID,
		DBInstanceID:  curInst,
		Generation:    "gen-r602-openrc",
		TargetVersion: "1.4.1",
		PrevVersion:   "1.4.0",
		TargetSHA256:  openrcSHA,
		Mode:          "openrc",
	}); err != nil {
		t.Fatalf("MarkUnconfirmed: %v", err)
	}
	parentClient := New(&config.Config{DataDir: openrcDataDir}, logger, WithAgentVersion("1.4.0"))
	instRes := parentClient.buildOpenRCInstalledUpgradeResult(wire.Upgrade{
		UpgradeID:      rec2.ID,
		TaskUID:        rec2.TaskUID,
		DBInstanceID:   curInst,
		ExpectedSHA256: openrcSHA,
		Version:        "1.4.1",
	})
	if instRes.BinarySHA256 != openrcSHA || instRes.Generation != "gen-r602-openrc" {
		t.Fatalf("R6-02: OpenRC installed missing committed target sha/generation: %+v", instRes)
	}
	trInst, err := st.TransitionAgentUpgradeStateTx(ctx, store.UpgradeTransitionInput{
		UpgradeID:       instRes.UpgradeID,
		TaskUID:         instRes.TaskUID,
		DBInstanceID:    instRes.DBInstanceID,
		NodeID:          node.ID,
		Version:         instRes.Version,
		Phase:           instRes.Phase,
		TargetState:     store.UpgradeStateInstalled,
		Message:         "installed on disk",
		Finished:        false,
		BinarySHA256:    instRes.BinarySHA256,
		Generation:      instRes.Generation,
		CurrentDBInstID: curInst,
	})
	if err != nil || trInst.Status != store.UpgradeTransitionApplied {
		t.Fatalf("R6-02: real OpenRC installed must be accepted by master, status=%s reason=%q err=%v", trInst.Status, trInst.RejectReason, err)
	}
	got2, _ := st.GetAgentUpgradeByID(ctx, rec2.ID)
	if got2.State != store.UpgradeStateInstalled || got2.Generation != "gen-r602-openrc" {
		t.Fatalf("R6-02: expected DB installed + bound generation, got %+v", got2)
	}

	// 3. R6-03：ActiveUpgrade 跟踪状态设置与清除
	parentClient.setActiveUpgrade(rec2.ID, rec2.TaskUID)
	gotID, gotUID := parentClient.currentActiveUpgrade()
	if gotID != rec2.ID || gotUID != rec2.TaskUID {
		t.Fatalf("R6-03: unexpected active upgrade state: id=%d uid=%q", gotID, gotUID)
	}
	parentClient.clearActiveUpgrade()
	gotID, gotUID = parentClient.currentActiveUpgrade()
	if gotID != 0 || gotUID != "" {
		t.Fatalf("R6-03: expected cleared active upgrade state, got id=%d uid=%q", gotID, gotUID)
	}
}
