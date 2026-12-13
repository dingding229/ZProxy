package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"zproxy/internal/release"
	"zproxy/internal/wire"
)

func TestSDNotifyDatagram(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "notify.sock")

	pc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen unixgram: %v", err)
	}
	defer pc.Close()

	msg := FormatMainPIDReady(12345)
	if msg != "MAINPID=12345\nREADY=1" {
		t.Fatalf("unexpected format: %q", msg)
	}
	if err := NotifySocket(sockPath, msg); err != nil {
		t.Fatalf("NotifySocket: %v", err)
	}

	buf := make([]byte, 256)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := pc.Read(buf)
	if err != nil {
		t.Fatalf("read unixgram: %v", err)
	}
	if got := string(buf[:n]); got != "MAINPID=12345\nREADY=1" {
		t.Fatalf("got %q, want %q", got, "MAINPID=12345\nREADY=1")
	}

	// 空 socket 静默跳过
	if err := NotifySocket("", "READY=1"); err != nil {
		t.Fatalf("empty socket should be no-op, got: %v", err)
	}
}

func TestFDPassEncodeDecode(t *testing.T) {
	entries := []FDEntry{
		{Tag: "fwd-1", Network: "tcp", Listen: "::", Port: 10001, FD: 3},
		{Tag: "fwd-1", Network: "udp", Listen: "::", Port: 10001, FD: 4},
		{Tag: "inb-vless", Network: "tcp", Listen: "0.0.0.0", Port: 1443, FD: 5},
	}
	raw, err := EncodeFDs(entries)
	if err != nil {
		t.Fatalf("EncodeFDs: %v", err)
	}
	got, err := DecodeFDs(raw)
	if err != nil {
		t.Fatalf("DecodeFDs: %v", err)
	}
	if len(got) != len(entries) {
		t.Fatalf("len=%d, want %d", len(got), len(entries))
	}
	for i := range entries {
		if got[i] != entries[i] {
			t.Fatalf("entry[%d]=%+v, want %+v", i, got[i], entries[i])
		}
	}

	// 非法条目应报错
	if _, err := DecodeFDs(`[{"tag":"","network":"tcp","port":80,"fd":3}]`); err == nil {
		t.Fatal("expected error for empty tag")
	}
	if _, err := DecodeFDs(`[{"tag":"x","network":"icmp","port":80,"fd":3}]`); err == nil {
		t.Fatal("expected error for bad network")
	}
	if _, err := DecodeFDs(`[{"tag":"x","network":"tcp","port":80,"fd":2}]`); err == nil {
		t.Fatal("expected error for fd < 3")
	}
}

func TestCheckRollbackDecisions(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	t.Run("within window rolls back to prev", func(t *testing.T) {
		dir := t.TempDir()
		binPath := filepath.Join(dir, "zproxy-agent")
		prevPath := binPath + ".prev"
		if err := os.WriteFile(binPath, []byte("bad-v2"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prevPath, []byte("good-v1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := MarkUnconfirmed(dir, State{
			TargetVersion: "v2.0.0",
			PrevVersion:   "v1.0.0",
			SwitchedAt:    now.Add(-2 * time.Minute).Unix(),
			BinPath:       binPath,
			PrevBinPath:   prevPath,
		}); err != nil {
			t.Fatal(err)
		}

		rolled, st, err := CheckRollback(dir, binPath, now, 5*time.Minute)
		if err != nil {
			t.Fatalf("CheckRollback: %v", err)
		}
		if !rolled || st.Phase != PhaseRolledBack {
			t.Fatalf("expected rollback, got rolled=%v phase=%s", rolled, st.Phase)
		}
		gotBin, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotBin) != "good-v1" {
			t.Fatalf("binary content = %q, want good-v1", string(gotBin))
		}

		// N26：回滚终态持久化在 outbox 中，state.json 保持 rolled_back，按任务 ID ACK 后才清除 outbox
		entries, oerr := LoadOutbox(dir)
		if oerr != nil || len(entries) != 1 || entries[0].Phase != string(PhaseRolledBack) || entries[0].Version != "v2.0.0" {
			t.Fatalf("expected rolled_back outbox entry, got entries=%+v err=%v", entries, oerr)
		}
		if acked, aerr := AckOutbox(dir, entries[0].UpgradeID, entries[0].Phase); aerr != nil || !acked {
			t.Fatalf("expected AckOutbox true, got acked=%v err=%v", acked, aerr)
		}
		if after, _ := LoadOutbox(dir); len(after) != 0 {
			t.Fatalf("expected outbox empty after ack, got %+v", after)
		}
	})

	t.Run("after window continues observation instead of confirming", func(t *testing.T) {
		dir := t.TempDir()
		binPath := filepath.Join(dir, "zproxy-agent")
		prevPath := binPath + ".prev"
		_ = os.WriteFile(binPath, []byte("v2"), 0o755)
		_ = os.WriteFile(prevPath, []byte("v1"), 0o755)
		_ = MarkUnconfirmed(dir, State{
			TargetVersion: "v2.0.0",
			PrevVersion:   "v1.0.0",
			SwitchedAt:    now.Add(-6 * time.Minute).Unix(),
			BinPath:       binPath,
			PrevBinPath:   prevPath,
		})

		rolled, st, err := CheckRollback(dir, binPath, now, 5*time.Minute)
		if err != nil {
			t.Fatalf("CheckRollback: %v", err)
		}
		if rolled || st.Phase != PhaseUnconfirmed || !st.BootObserved {
			t.Fatalf("N09: expected continued observation (unconfirmed + boot_observed), got rolled=%v st=%+v", rolled, st)
		}
		gotBin, _ := os.ReadFile(binPath)
		if string(gotBin) != "v2" {
			t.Fatalf("binary should remain v2, got %q", string(gotBin))
		}
	})

	t.Run("already confirmed does not rollback", func(t *testing.T) {
		dir := t.TempDir()
		binPath := filepath.Join(dir, "zproxy-agent")
		_ = os.WriteFile(binPath, []byte("v2"), 0o755)
		switched := now.Add(-10 * time.Minute)
		_ = MarkUnconfirmed(dir, State{
			UpgradeID:      1,
			Generation:     "gen-confirmed-1",
			TargetVersion:  "v2.0.0",
			PrevVersion:    "v1.0.0",
			SwitchedAt:     switched.Unix(),
			SwitchedAtNano: switched.UnixNano(),
			ReadyAtNano:    switched.UnixNano(),
			BinPath:        binPath,
			PrevBinPath:    binPath + ".prev",
		})
		if _, ok, err := ConfirmWithIdentity(dir, ConfirmIdentity{
			IsUpgradeChild: true,
			UpgradeID:      1,
			Generation:     "gen-confirmed-1",
			Version:        "v2.0.0",
			ProcessStartAt: switched,
			Now:            now,
			Window:         5 * time.Minute,
		}); err != nil || !ok {
			t.Fatalf("ConfirmWithIdentity: ok=%v err=%v", ok, err)
		}

		rolled, st, err := CheckRollback(dir, binPath, now, 5*time.Minute)
		if err != nil {
			t.Fatalf("CheckRollback: %v", err)
		}
		if rolled || st.Phase != PhaseConfirmed {
			t.Fatalf("expected no rollback, got rolled=%v phase=%s", rolled, st.Phase)
		}
	})
}

func TestDownloadAndVerify(t *testing.T) {
	pubB64, privB64, err := release.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := release.ParsePrivateKey(privB64)
	if err != nil {
		t.Fatal(err)
	}

	binContent := []byte("#!/bin/sh\necho zproxy-agent v1.2.3\n")
	binSum := sha256.Sum256(binContent)
	binSHA := hex.EncodeToString(binSum[:])
	platform := runtime.GOOS + "-" + runtime.GOARCH

	manifest := release.Manifest{
		Version:   "v1.2.3",
		CreatedAt: 1700000000,
		Files: map[string]release.ManifestFile{
			platform: {
				URL:    "/dl/agent/v1.2.3/zproxy-agent-" + platform,
				SHA256: binSHA,
				Size:   int64(len(binContent)),
			},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestSum := sha256.Sum256(manifestBytes)
	manifestSHA := hex.EncodeToString(manifestSum[:])
	sigBytes := []byte(release.SignManifest(priv, manifestBytes))

	var serveSig []byte = sigBytes
	var serveBin []byte = binContent

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/agent/v1.2.3/manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/dl/agent/v1.2.3/manifest.json.sig":
			_, _ = w.Write(serveSig)
		case "/dl/agent/v1.2.3/zproxy-agent-" + platform:
			_, _ = w.Write(serveBin)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Run("valid signature and binary", func(t *testing.T) {
		serveSig = sigBytes
		serveBin = binContent
		u := NewUpgrader(Config{
			MasterURL:          srv.URL,
			DataDir:            t.TempDir(),
			PublicKeysOverride: pubB64,
			HTTPClient:         srv.Client(),
		})
		path, err := u.DownloadAndVerify(context.Background(), wire.Upgrade{
			Version: "v1.2.3",
			URL:     "/dl/agent/v1.2.3/manifest.json",
			SHA256:  manifestSHA,
		})
		if err != nil {
			t.Fatalf("DownloadAndVerify: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != string(binContent) {
			t.Fatalf("downloaded binary mismatch: err=%v len=%d", err, len(got))
		}
	})

	t.Run("tampered signature rejected", func(t *testing.T) {
		serveSig = []byte(base64.StdEncoding.EncodeToString(make([]byte, 64)))
		serveBin = binContent
		u := NewUpgrader(Config{
			MasterURL:          srv.URL,
			DataDir:            t.TempDir(),
			PublicKeysOverride: pubB64,
			HTTPClient:         srv.Client(),
		})
		_, err := u.DownloadAndVerify(context.Background(), wire.Upgrade{
			Version: "v1.2.3",
			URL:     "/dl/agent/v1.2.3/manifest.json",
			SHA256:  manifestSHA,
		})
		if err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected signature error, got: %v", err)
		}
	})

	t.Run("tampered binary rejected", func(t *testing.T) {
		serveSig = sigBytes
		tampered := append([]byte(nil), binContent...)
		tampered[0] ^= 0xff
		serveBin = tampered
		u := NewUpgrader(Config{
			MasterURL:          srv.URL,
			DataDir:            t.TempDir(),
			PublicKeysOverride: pubB64,
			HTTPClient:         srv.Client(),
		})
		_, err := u.DownloadAndVerify(context.Background(), wire.Upgrade{
			Version: "v1.2.3",
			URL:     "/dl/agent/v1.2.3/manifest.json",
			SHA256:  manifestSHA,
		})
		if err == nil || !strings.Contains(err.Error(), "sha256") {
			t.Fatalf("expected binary sha256 error, got: %v", err)
		}
	})

	t.Run("cross-origin url rejected", func(t *testing.T) {
		u := NewUpgrader(Config{
			MasterURL:          srv.URL,
			DataDir:            t.TempDir(),
			PublicKeysOverride: pubB64,
			HTTPClient:         srv.Client(),
		})
		_, err := u.DownloadAndVerify(context.Background(), wire.Upgrade{
			Version: "v1.2.3",
			URL:     "https://evil.example.com/manifest.json",
			SHA256:  manifestSHA,
		})
		if err == nil || !strings.Contains(err.Error(), "cross-origin") {
			t.Fatalf("expected cross-origin error, got: %v", err)
		}
	})
}

func TestUnsignedFailClosed(t *testing.T) {
	origKeys := release.PublicKeys
	release.PublicKeys = ""
	t.Cleanup(func() { release.PublicKeys = origKeys })

	binContent := []byte("#!/bin/sh\necho zproxy-agent v1.2.3\n")
	binSum := sha256.Sum256(binContent)
	binSHA := hex.EncodeToString(binSum[:])
	platform := runtime.GOOS + "-" + runtime.GOARCH

	manifest := release.Manifest{
		Version:   "v1.2.3",
		CreatedAt: 1700000000,
		Files: map[string]release.ManifestFile{
			platform: {
				URL:    "/dl/agent/v1.2.3/zproxy-agent-" + platform,
				SHA256: binSHA,
				Size:   int64(len(binContent)),
			},
		},
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")
	manifestSum := sha256.Sum256(manifestBytes)
	manifestSHA := hex.EncodeToString(manifestSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/agent/v1.2.3/manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/dl/agent/v1.2.3/zproxy-agent-" + platform:
			_, _ = w.Write(binContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 非 dev 版本（如 v1.0.0）未注入公钥时必须 fail-closed 拒绝升级
	uProd := NewUpgrader(Config{
		MasterURL:      srv.URL,
		DataDir:        t.TempDir(),
		CurrentVersion: "v1.0.0",
		HTTPClient:     srv.Client(),
	})
	_, err := uProd.DownloadAndVerify(context.Background(), wire.Upgrade{
		Version: "v1.2.3",
		URL:     "/dl/agent/v1.2.3/manifest.json",
		SHA256:  manifestSHA,
	})
	if err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("expected fail-closed error for non-dev build without public keys, got: %v", err)
	}

	// 显式 dev 构建允许跳过验签（仅依赖同源 + SHA-256）
	uDev := NewUpgrader(Config{
		MasterURL:      srv.URL,
		DataDir:        t.TempDir(),
		CurrentVersion: "dev",
		HTTPClient:     srv.Client(),
	})
	path, err := uDev.DownloadAndVerify(context.Background(), wire.Upgrade{
		Version: "v1.2.3",
		URL:     "/dl/agent/v1.2.3/manifest.json",
		SHA256:  manifestSHA,
	})
	if err != nil {
		t.Fatalf("dev build should allow unsigned same-origin sha256 match, got: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected downloaded binary at %s: %v", path, err)
	}
}

func TestCrossOriginRedirectRejected(t *testing.T) {
	pubB64, privB64, err := release.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := release.ParsePrivateKey(privB64)

	binContent := []byte("redirected-binary")
	binSum := sha256.Sum256(binContent)
	binSHA := hex.EncodeToString(binSum[:])
	platform := runtime.GOOS + "-" + runtime.GOARCH

	// 外部恶意服务器
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(binContent)
	}))
	defer evilSrv.Close()

	manifest := release.Manifest{
		Version:   "v1.2.3",
		CreatedAt: 1700000000,
		Files: map[string]release.ManifestFile{
			platform: {
				URL:    "/dl/agent/v1.2.3/zproxy-agent-" + platform,
				SHA256: binSHA,
				Size:   int64(len(binContent)),
			},
		},
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")
	manifestSum := sha256.Sum256(manifestBytes)
	manifestSHA := hex.EncodeToString(manifestSum[:])
	sigBytes := []byte(release.SignManifest(priv, manifestBytes))

	redirectMode := "cross"
	masterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/agent/v1.2.3/manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/dl/agent/v1.2.3/manifest.json.sig":
			_, _ = w.Write(sigBytes)
		case "/dl/agent/v1.2.3/zproxy-agent-" + platform:
			if redirectMode == "cross" {
				http.Redirect(w, r, evilSrv.URL+"/evil.bin", http.StatusFound)
			} else {
				http.Redirect(w, r, "/dl/actual.bin", http.StatusFound)
			}
		case "/dl/actual.bin":
			_, _ = w.Write(binContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer masterSrv.Close()

	u := NewUpgrader(Config{
		MasterURL:          masterSrv.URL,
		DataDir:            t.TempDir(),
		CurrentVersion:     "v1.0.0",
		PublicKeysOverride: pubB64,
		HTTPClient:         masterSrv.Client(),
	})

	// 跨源重定向必须被拒绝
	_, err = u.DownloadAndVerify(context.Background(), wire.Upgrade{
		Version: "v1.2.3",
		URL:     "/dl/agent/v1.2.3/manifest.json",
		SHA256:  manifestSHA,
	})
	if err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("expected cross-origin redirect error, got: %v", err)
	}

	// 同源重定向应允许通过
	redirectMode = "same"
	if _, err := u.DownloadAndVerify(context.Background(), wire.Upgrade{
		Version: "v1.2.3",
		URL:     "/dl/agent/v1.2.3/manifest.json",
		SHA256:  manifestSHA,
	}); err != nil {
		t.Fatalf("same-origin redirect should succeed, got: %v", err)
	}
}

func TestSwitchoverCallsOnDowngradeOnlyOnDowngrade(t *testing.T) {
	// 1. 降级（0.0.17 -> 0.0.15）：即使子进程启动失败，OnDowngrade 也应在启动前被触发，且随后 RecoverSwitchover 恢复。
	var downgradeCalled, recoverCalled bool
	uDown := NewUpgrader(Config{
		DataDir:        t.TempDir(),
		CurrentVersion: "v0.0.17",
		ReadyTimeout:   time.Second,
		Hooks: Hooks{
			OnDowngrade:       func() { downgradeCalled = true },
			RecoverSwitchover: func(context.Context) { recoverCalled = true },
		},
	})
	_ = uDown.Switchover(context.Background(), "/nonexistent/zproxy-agent", "v0.0.15", nil)
	if !downgradeCalled {
		t.Fatalf("expected OnDowngrade to be called when downgrading v0.0.17 -> v0.0.15")
	}
	if !recoverCalled {
		t.Fatalf("expected RecoverSwitchover to be called after failed switchover")
	}

	// 2. 升级（0.0.17 -> 0.0.18）：不得调用 OnDowngrade。
	downgradeCalled = false
	uUp := NewUpgrader(Config{
		DataDir:        t.TempDir(),
		CurrentVersion: "v0.0.17",
		ReadyTimeout:   time.Second,
		Hooks: Hooks{
			OnDowngrade: func() { downgradeCalled = true },
		},
	})
	_ = uUp.Switchover(context.Background(), "/nonexistent/zproxy-agent", "v0.0.18", nil)
	if downgradeCalled {
		t.Fatalf("expected OnDowngrade NOT to be called when upgrading v0.0.17 -> v0.0.18")
	}
}
