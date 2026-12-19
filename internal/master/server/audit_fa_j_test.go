package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/buildinfo"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
	"zproxy/internal/release"
)

func TestFAJ02BatchUpgradeTimeoutPreservesNonTerminalAndAcceptsLateInstalledConfirmed(t *testing.T) {
	srv, _ := newInternalTestServer(t)
	ctx := context.Background()
	node, err := srv.store.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-j02", Address: "127.0.0.1", TokenHash: "hash-j02"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	// 1. 构造超时前仍处于 downloading 的任务，验证条件更新只改 message、保持非终态，
	// 从而超时后到达的 installed 与 confirmed 仍可推进至 succeeded。
	rec, err := srv.store.CreateAgentUpgradeWithBindingForInstance(ctx, "", node.ID, "1.2.0", store.UpgradeStateDownloading, "upgrade dispatched", "", "", "")
	if err != nil {
		t.Fatalf("create upgrade: %v", err)
	}

	updated, err := srv.store.UpdateAgentUpgradeMessageIfInStates(
		ctx,
		srv.store.CurrentDBInstanceID(),
		rec.ID,
		[]string{
			store.UpgradeStatePending,
			store.UpgradeStateDownloading,
			store.UpgradeStateSwitching,
			store.UpgradeStateConnected,
			store.UpgradeStateReady,
		},
		"batch upgrade wait timed out; awaiting agent report",
	)
	if err != nil || !updated {
		t.Fatalf("expected conditional message update on downloading state, updated=%v err=%v", updated, err)
	}
	afterTimeout := storetest.Upgrade(t, srv.store, rec.ID)
	if afterTimeout.State != store.UpgradeStateDownloading || afterTimeout.FinishedAt != 0 {
		t.Fatalf("FA-J-02: timeout must keep state non-terminal (downloading, finished_at=0), got %+v", afterTimeout)
	}

	// 超时后到达的 installed 与 confirmed 必须仍被采纳
	if err := srv.store.UpdateAgentUpgradeStateForInstance(ctx, "", rec.ID, store.UpgradeStateInstalled, "installed on disk", false); err != nil {
		t.Fatalf("update installed after timeout: %v", err)
	}
	// 再次尝试超时条件更新：已进入 installed，绝不得被覆盖！
	updated2, err := srv.store.UpdateAgentUpgradeMessageIfInStates(
		ctx,
		srv.store.CurrentDBInstanceID(),
		rec.ID,
		[]string{
			store.UpgradeStatePending,
			store.UpgradeStateDownloading,
			store.UpgradeStateSwitching,
			store.UpgradeStateConnected,
			store.UpgradeStateReady,
		},
		"should not overwrite installed",
	)
	if err != nil || updated2 {
		t.Fatalf("FA-J-02: conditional update must NOT overwrite installed state, updated=%v err=%v", updated2, err)
	}
	if err := srv.store.UpdateAgentUpgradeStateForInstance(ctx, "", rec.ID, store.UpgradeStateSucceeded, "upgrade confirmed stable", true); err != nil {
		t.Fatalf("update succeeded after timeout: %v", err)
	}
	finalRec := storetest.Upgrade(t, srv.store, rec.ID)
	if finalRec.State != store.UpgradeStateSucceeded || finalRec.FinishedAt == 0 {
		t.Fatalf("expected late confirmed to reach succeeded, got %+v", finalRec)
	}
}

func TestFAJ08ListAgentReleasesNeverMarksSignedWithoutValidKeyAndRejectsConcurrentNodeUpgrade(t *testing.T) {
	srv, _ := newInternalTestServer(t)
	ctx := context.Background()

	// 1. 准备一个带假 .sig 的发布目录
	dlDir := filepath.Join(srv.cfg.DownloadDir(), "agent", "1.2.0")
	if err := os.MkdirAll(dlDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mf := release.Manifest{
		Version:   "1.2.0",
		CreatedAt: time.Now().Unix(),
		Files: map[string]release.ManifestFile{
			"linux-amd64": {
				URL:    "zproxy-agent-linux-amd64",
				SHA256: strings.Repeat("a", 64),
				Size:   100,
			},
		},
	}
	raw, _ := json.Marshal(mf)
	_ = os.WriteFile(filepath.Join(dlDir, "manifest.json"), raw, 0o644)
	_ = os.WriteFile(filepath.Join(dlDir, "manifest.json.sig"), []byte("garbage-non-empty-sig\n"), 0o644)

	origKeys := release.PublicKeys
	defer func() { release.PublicKeys = origKeys }()

	// 1a. 无公钥构建下不得因 .sig 非空就标 Signed=true（旧代码返回 true）
	release.PublicKeys = ""
	rels, _ := srv.listAgentReleases()
	if len(rels) != 1 || rels[0].Signed {
		t.Fatalf("FA-J-08: empty keys must NOT mark release Signed=true, got %+v", rels)
	}

	// 1b. 公钥损坏无法解析时同样必须标 Signed=false（旧代码吞错后返回 true）
	release.PublicKeys = "not-valid-base64!!!"
	rels, _ = srv.listAgentReleases()
	if len(rels) != 1 || rels[0].Signed {
		t.Fatalf("FA-J-08: invalid keys must NOT mark release Signed=true, got %+v", rels)
	}

	// 2. FA-J-12：目录版本与 manifest.Version 不一致时 validateReleaseForUpgrade 提前拒绝
	badDir := filepath.Join(srv.cfg.DownloadDir(), "agent", "1.2.1")
	_ = os.MkdirAll(badDir, 0o755)
	_ = os.WriteFile(filepath.Join(badDir, "manifest.json"), raw, 0o644) // manifest 内是 1.2.0，目录是 1.2.1
	release.PublicKeys = ""
	if _, code, _ := srv.validateReleaseForUpgrade("1.2.1"); code != "bad_request" {
		t.Fatalf("FA-J-12: expected bad_request on version mismatch, got code=%q", code)
	}

	// 3. FA-J-08：isUpgradeActiveInProgress 拦截重复并发升级
	node, err := srv.store.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-j08", Address: "127.0.0.1", TokenHash: "hash-j08"})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := srv.store.CreateAgentUpgradeWithBindingForInstance(ctx, "", node.ID, "1.2.0", store.UpgradeStateDownloading, "in flight", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !isUpgradeActiveInProgress(rec, store.Now()) {
		t.Fatalf("expected active downloading upgrade to be detected as in-progress")
	}
	// 超过 10 分钟的陈旧记录不永久阻断
	if isUpgradeActiveInProgress(rec, rec.StartedAt+700) {
		t.Fatalf("expected stale (>10m) upgrade not to block retries permanently")
	}
}

func TestFAJ11InstallScriptErrorCodeDistinguishesMissingPublicKey(t *testing.T) {
	srv, _ := newInternalTestServer(t)
	srv.cfg.PublicURL = "https://panel.example.com"

	origKeys := release.PublicKeys
	origVer := buildinfo.Version
	defer func() {
		release.PublicKeys = origKeys
		buildinfo.Version = origVer
	}()

	buildinfo.Version = "1.0.0"
	release.PublicKeys = ""

	req := httptest.NewRequest(http.MethodGet, "/dl/install-agent.sh", nil)
	w := httptest.NewRecorder()
	srv.handleInstallAgentScript(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when non-dev release public key is missing, got %d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "release_public_key_missing") {
		t.Fatalf("expected error code release_public_key_missing, got %s", w.Body.String())
	}
}
