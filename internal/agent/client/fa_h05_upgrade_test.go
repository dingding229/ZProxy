package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/release"
	"zproxy/internal/wire"
)

// TestFAH05_RunUpgradePostSwitchoverFlushFailureExitsWithoutReportingFailed 验证 FA-H-05 / FA-J-01（Client 侧）：
// 当 SwitchoverWithID 返回 *upgrade.PostSwitchoverError 时（OpenRC 与 systemd 均适用）：
// 1. 不得向主控发送 UpgradePhaseFailed；
// 2. 不得复位 upgradeInProgress 为 false（禁止旧进程再接新升级）；
// 3. 记录带 upgrade_id / target_version / err 的 Error 日志；
// 4. 继续调用 onUpgradeExit 正常退出，交由新进程或 supervise-daemon 接管。
func TestFAH05_RunUpgradePostSwitchoverFlushFailureExitsWithoutReportingFailed(t *testing.T) {
	pubB64, privB64, err := release.GenerateKeypair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	priv, err := release.ParsePrivateKey(privB64)
	if err != nil {
		t.Fatalf("parse priv: %v", err)
	}

	for _, mode := range []string{"openrc", "systemd"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "openrc" {
				t.Setenv("ZPROXY_OPENRC", "1")
			} else {
				t.Setenv("ZPROXY_OPENRC", "0")
			}

			dir := t.TempDir()
			binPath := filepath.Join(dir, "zproxy-agent")
			if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho 'zproxy-agent 0.0.19'\n"), 0o755); err != nil {
				t.Fatalf("write old bin: %v", err)
			}

			// 构造假新版二进制：支持 -version/--version 自检，且在 systemd 模式下向 fd=3 写 READY 后短暂存活
			newBinContent := []byte("#!/bin/sh\nif [ \"$1\" = \"-version\" ] || [ \"$1\" = \"--version\" ]; then echo 'zproxy-agent 0.0.20'; exit 0; fi\nprintf 'READY\\n' >&3\nsleep 1\nexit 0\n")
			sum := sha256.Sum256(newBinContent)
			newSHA := hex.EncodeToString(sum[:])

			platform := runtime.GOOS + "-" + runtime.GOARCH
			manifest := release.Manifest{
				Version:   "0.0.20",
				CreatedAt: 1760000000,
				Files: map[string]release.ManifestFile{
					platform: {
						URL:    "/dl/agent/0.0.20/zproxy-agent-" + platform,
						SHA256: newSHA,
						Size:   int64(len(newBinContent)),
					},
				},
			}
			manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
			if err != nil {
				t.Fatalf("marshal manifest: %v", err)
			}
			mSum := sha256.Sum256(manifestBytes)
			manifestSHA := hex.EncodeToString(mSum[:])
			sigBytes := []byte(release.SignManifest(priv, manifestBytes))

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/dl/agent/0.0.20/manifest.json":
					_, _ = w.Write(manifestBytes)
				case "/dl/agent/0.0.20/manifest.json.sig":
					_, _ = w.Write(sigBytes)
				case "/dl/agent/0.0.20/zproxy-agent-" + platform:
					_, _ = w.Write(newBinContent)
				default:
					http.NotFound(w, r)
				}
			}))
			defer ts.Close()

			var logBuf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
			cfg := &config.Config{MasterURL: ts.URL, Token: "tok", DataDir: dir}

			up := upgrade.NewUpgrader(upgrade.Config{
				MasterURL:          ts.URL,
				Token:              "tok",
				DataDir:            dir,
				BinPath:            binPath,
				CurrentVersion:     "0.0.19",
				DrainTimeout:       2 * time.Second,
				ReadyTimeout:       5 * time.Second,
				HTTPClient:         ts.Client(),
				PublicKeysOverride: pubB64,
				Log:                log,
				Hooks: upgrade.Hooks{
					ActiveConns:  func() int { return 0 },
					FlushTraffic: func() error { return errors.New("injected flush disk full") },
				},
			})

			var exitCalled atomic.Bool
			c := New(cfg, log,
				WithUpgrader(up),
				WithOnUpgradeExit(func() { exitCalled.Store(true) }),
			)

			var mu sync.Mutex
			var results []wire.UpgradeResult
			writeMsg := func(_ context.Context, typ wire.Type, _ string, data any) error {
				if typ == wire.TypeUpgradeResult {
					if res, ok := data.(wire.UpgradeResult); ok {
						mu.Lock()
						results = append(results, res)
						mu.Unlock()
					}
				}
				return nil
			}

			c.upgradeInProgress.Store(true)
			c.drainWG.Add(1)
			c.runUpgrade(context.Background(), context.Background(), "req-1", wire.Upgrade{
				UpgradeID: 777,
				Version:   "0.0.20",
				URL:       "/dl/agent/0.0.20/manifest.json",
				SHA256:    manifestSHA,
			}, writeMsg)

			if !exitCalled.Load() {
				t.Fatalf("FA-H-05/FA-J-01(%s): expected onUpgradeExit to be called despite PostSwitchoverError; logs=%s", mode, logBuf.String())
			}
			if !c.upgradeInProgress.Load() {
				t.Fatalf("FA-H-05/FA-J-01(%s): must NOT reset upgradeInProgress after post-switchover flush failure", mode)
			}
			mu.Lock()
			for _, res := range results {
				if res.Phase == wire.UpgradePhaseFailed || !res.OK {
					mu.Unlock()
					t.Fatalf("FA-H-05/FA-J-01(%s): must NOT report PhaseFailed to master after committed switchover, got %+v", mode, res)
				}
			}
			mu.Unlock()
			logs := logBuf.String()
			if !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "upgrade_id=777") || !strings.Contains(logs, "target_version=0.0.20") {
				t.Fatalf("FA-H-05/FA-J-01(%s): expected ERROR log with upgrade_id & target_version, got: %s", mode, logs)
			}
		})
	}
}
