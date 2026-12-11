package releasesync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/release"
)

func TestCheckNowDownloadsValidAndDiscardsBadSignature(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	pubB64, privB64, err := release.GenerateKeypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	_, badPrivB64, err := release.GenerateKeypair()
	if err != nil {
		t.Fatalf("keygen bad: %v", err)
	}
	pubKeys, _ := release.ParsePublicKeys(pubB64)
	goodPriv, _ := release.ParsePrivateKey(privB64)
	badPriv, _ := release.ParsePrivateKey(badPrivB64)

	goodBin := []byte("valid-agent-binary-v0.0.2")
	goodSum := sha256.Sum256(goodBin)
	goodManifest, _ := json.Marshal(release.Manifest{
		Version:         "0.0.2",
		CreatedAt:       1700000002,
		ProtocolVersion: 1,
		Files: map[string]release.ManifestFile{
			"linux-amd64": {
				URL:    "zproxy-agent-linux-amd64",
				SHA256: hex.EncodeToString(goodSum[:]),
				Size:   int64(len(goodBin)),
			},
		},
	})
	goodSig := release.SignManifest(goodPriv, goodManifest)

	badBin := []byte("tampered-agent-binary-v0.0.3")
	badSum := sha256.Sum256(badBin)
	badManifest, _ := json.Marshal(release.Manifest{
		Version:         "0.0.3",
		CreatedAt:       1700000003,
		ProtocolVersion: 1,
		Files: map[string]release.ManifestFile{
			"linux-amd64": {
				URL:    "zproxy-agent-linux-amd64",
				SHA256: hex.EncodeToString(badSum[:]),
				Size:   int64(len(badBin)),
			},
		},
	})
	badSig := release.SignManifest(badPriv, badManifest)

	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		feed := []map[string]any{
			{
				"tag_name": "agent-v0.0.2",
				"draft":    false,
				"assets": []map[string]string{
					{"name": "manifest.json", "browser_download_url": srvURL + "/dl/0.0.2/manifest.json"},
					{"name": "manifest.json.sig", "browser_download_url": srvURL + "/dl/0.0.2/manifest.json.sig"},
					{"name": "zproxy-agent-linux-amd64", "browser_download_url": srvURL + "/dl/0.0.2/zproxy-agent-linux-amd64"},
				},
			},
			{
				"tag_name": "agent-v0.0.3",
				"draft":    false,
				"assets": []map[string]string{
					{"name": "manifest.json", "browser_download_url": srvURL + "/dl/0.0.3/manifest.json"},
					{"name": "manifest.json.sig", "browser_download_url": srvURL + "/dl/0.0.3/manifest.json.sig"},
					{"name": "zproxy-agent-linux-amd64", "browser_download_url": srvURL + "/dl/0.0.3/zproxy-agent-linux-amd64"},
				},
			},
			{
				"tag_name": "master-v0.0.2", // 应忽略非 agent-v* 标签
				"draft":    false,
				"assets":   []map[string]string{},
			},
		}
		_ = json.NewEncoder(w).Encode(feed)
	})
	mux.HandleFunc("/dl/0.0.2/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(goodManifest) })
	mux.HandleFunc("/dl/0.0.2/manifest.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(goodSig)) })
	mux.HandleFunc("/dl/0.0.2/zproxy-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(goodBin) })
	mux.HandleFunc("/dl/0.0.3/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(badManifest) })
	mux.HandleFunc("/dl/0.0.3/manifest.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(badSig)) })
	mux.HandleFunc("/dl/0.0.3/zproxy-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(badBin) })

	ts := httptest.NewServer(mux)
	defer ts.Close()
	srvURL = ts.URL

	// 验证数据库残留的旧配置（如 "off" 或自定义 URL）一律被忽略，且未设环境变量时固定为 GitHub Releases。
	if err := st.SetSetting(ctx, SettingReleaseSource, "off"); err != nil {
		t.Fatalf("set legacy release source: %v", err)
	}
	svcCheck := New(st, dir, nil, WithTrustedKeys(pubKeys), WithHTTPClient(ts.Client()))
	if got := svcCheck.LoadSource(ctx); got != DefaultReleaseSource {
		t.Fatalf("expected DefaultReleaseSource ignoring DB setting, got %q", got)
	}

	// 测试环境通过隐藏环境变量 ZPROXY_AGENT_RELEASE_SOURCE 指向本地假发布源。
	t.Setenv(EnvReleaseSource, srvURL+"/releases")

	svc := New(st, dir, nil, WithTrustedKeys(pubKeys), WithHTTPClient(ts.Client()))
	res, err := svc.CheckNow(ctx)
	if err != nil {
		t.Fatalf("CheckNow: %v", err)
	}
	if len(res.Downloaded) != 1 || res.Downloaded[0] != "0.0.2" {
		t.Fatalf("expected downloaded=[0.0.2], got %+v", res.Downloaded)
	}
	if len(res.Rejected) != 1 || res.Rejected[0].Version != "0.0.3" {
		t.Fatalf("expected rejected=[0.0.3], got %+v", res.Rejected)
	}

	// 0.0.2 落盘且可读，0.0.3 不得存在
	if _, err := os.Stat(filepath.Join(dir, "dl", "agent", "0.0.2", "zproxy-agent-linux-amd64")); err != nil {
		t.Fatalf("expected 0.0.2 binary on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "dl", "agent", "0.0.3")); !os.IsNotExist(err) {
		t.Fatalf("expected 0.0.3 discarded, stat err=%v", err)
	}

	// 校验 events 表记录了验签失败事件
	var failEvents int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE type = ?`, EventVerifyFailed).Scan(&failEvents); err != nil {
		t.Fatalf("query events: %v", err)
	}
	if failEvents != 1 {
		t.Fatalf("expected 1 verify_failed event, got %d", failEvents)
	}

	// 再次检查：0.0.2 应跳过，不重复下载
	res2, err := svc.CheckNow(ctx)
	if err != nil {
		t.Fatalf("second CheckNow: %v", err)
	}
	if len(res2.Skipped) != 1 || res2.Skipped[0] != "0.0.2" {
		t.Fatalf("expected skipped=[0.0.2], got %+v", res2.Skipped)
	}
}

func TestFetchReleaseFeedSkipsPrereleaseAndDraft(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"tag_name":"agent-v1.0.0-rc.1","draft":false,"prerelease":true,"assets":[{"name":"manifest.json","browser_download_url":"https://example.com/rc/manifest.json"}]},
			{"tag_name":"agent-v1.0.1","draft":true,"prerelease":false,"assets":[{"name":"manifest.json","browser_download_url":"https://example.com/draft/manifest.json"}]},
			{"tag_name":"master-v1.0.0","draft":false,"prerelease":false,"assets":[]},
			{"tag_name":"agent-v1.0.0","draft":false,"prerelease":false,"assets":[{"name":"manifest.json","browser_download_url":"https://example.com/1.0.0/manifest.json"}]}
		]`))
	}))
	defer ts.Close()

	items, err := fetchReleaseFeed(context.Background(), ts.Client(), ts.URL)
	if err != nil {
		t.Fatalf("fetchReleaseFeed: %v", err)
	}
	if len(items) != 1 || items[0].Version != "1.0.0" {
		t.Fatalf("expected only [1.0.0], got %+v", items)
	}
}

func TestCheckNowManualBusyAndCooldown(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer ts.Close()
	t.Setenv(EnvReleaseSource, ts.URL)

	svc := New(st, dir, nil, WithHTTPClient(ts.Client()), WithManualCooldown(5*time.Second))

	errCh := make(chan error, 1)
	go func() {
		_, err := svc.CheckNowManual(ctx)
		errCh <- err
	}()

	<-started
	// 并发触发应立即返回 ErrBusy（非阻塞）
	if _, err := svc.CheckNowManual(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("concurrent CheckNowManual err = %v, want ErrBusy", err)
	}

	close(gate)
	if err := <-errCh; err != nil {
		t.Fatalf("first CheckNowManual err = %v", err)
	}

	// 冷却期内再次手动触发应返回 ErrRateLimited
	if _, err := svc.CheckNowManual(ctx); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("cooldown CheckNowManual err = %v, want ErrRateLimited", err)
	}
}
