package server_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/release"
)

func setupTestReleaseDir(t *testing.T, ver string, sign bool) (dir string, pubB64 string, manifestSHA string) {
	t.Helper()
	dir = t.TempDir()
	pub, privB64, err := release.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := release.ParsePrivateKey(privB64)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 = pub

	verDir := filepath.Join(dir, ver)
	if err := os.MkdirAll(verDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binData := []byte("fake-agent-binary-" + ver)
	binSum := sha256.Sum256(binData)
	binSHA := hex.EncodeToString(binSum[:])
	if err := os.WriteFile(filepath.Join(verDir, "zproxy-agent-linux-amd64"), binData, 0o755); err != nil {
		t.Fatal(err)
	}

	m := release.Manifest{
		Version:   ver,
		CreatedAt: 1700000000,
		Files: map[string]release.ManifestFile{
			"linux-amd64": {
				URL:    "/dl/agent/" + ver + "/zproxy-agent-linux-amd64",
				SHA256: binSHA,
				Size:   int64(len(binData)),
			},
		},
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	ms := sha256.Sum256(mb)
	manifestSHA = hex.EncodeToString(ms[:])
	if err := os.WriteFile(filepath.Join(verDir, "manifest.json"), mb, 0o644); err != nil {
		t.Fatal(err)
	}
	if sign {
		sig := release.SignManifest(priv, mb)
		if err := os.WriteFile(filepath.Join(verDir, "manifest.json.sig"), []byte(sig+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, pubB64, manifestSHA
}

func TestF2AgentUpgradeAPIs(t *testing.T) {
	dlDir, pubB64, _ := setupTestReleaseDir(t, "v1.2.0", true)
	t.Setenv("ZPROXY_AGENT_DL_DIR", dlDir)

	origPub := release.PublicKeys
	release.PublicKeys = pubB64
	t.Cleanup(func() { release.PublicKeys = origPub })

	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body string
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = string(b)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. GET /api/agent-releases 应返回 v1.2.0 且 latest=v1.2.0
	rec := doJSON(http.MethodGet, "/api/agent-releases", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("agent-releases status=%d body=%s", rec.Code, rec.Body.String())
	}
	var relResp struct {
		Latest   string `json:"latest"`
		Releases []struct {
			Version string `json:"version"`
			Signed  bool   `json:"signed"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &relResp); err != nil {
		t.Fatal(err)
	}
	if relResp.Latest != "v1.2.0" || len(relResp.Releases) != 1 || !relResp.Releases[0].Signed {
		t.Fatalf("unexpected releases response: %+v", relResp)
	}

	// 2. GET /dl/agent/v1.2.0/manifest.json 公开可下载
	dlReq := httptest.NewRequest(http.MethodGet, "/dl/agent/v1.2.0/manifest.json", nil)
	dlRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("dl manifest status=%d", dlRec.Code)
	}

	// 3. 创建节点（旧版本 v1.0.0），检查 upgrade_available=true
	node, err := st.CreateNodeAtomic(context.Background(), store.CreateNodeAtomicParams{Name: "n1", Address: "1.2.3.4", TokenHash: "tok-hash-f2-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeHello(context.Background(), node.ID, "v1.0.0", "{}", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}

	rec = doJSON(http.MethodGet, "/api/nodes", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list nodes status=%d", rec.Code)
	}
	var listResp struct {
		Nodes []struct {
			ID               int64  `json:"id"`
			AgentVersion     string `json:"agent_version"`
			UpgradeAvailable bool   `json:"upgrade_available"`
			UpgradeState     string `json:"upgrade_state"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Nodes) != 1 || !listResp.Nodes[0].UpgradeAvailable {
		t.Fatalf("expected upgrade_available=true, got %+v", listResp.Nodes)
	}

	// 4. 离线节点触发升级应返回 409
	rec = doJSON(http.MethodPost, "/api/nodes/1/upgrade", map[string]any{"version": "v1.2.0"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("offline upgrade expected 409, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 5. 篡改签名后主控预检应拒绝（400）
	if err := os.WriteFile(filepath.Join(dlDir, "v1.2.0", "manifest.json.sig"), []byte(base64.StdEncoding.EncodeToString(make([]byte, 64))), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(http.MethodPost, "/api/nodes/1/upgrade", map[string]any{"version": "v1.2.0"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tampered sig expected 400, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 6. 写入升级记录并查询 GET /api/nodes/1/upgrade 与节点详情 upgrade_state
	up, err := st.CreateAgentUpgradeWithBindingForInstance(context.Background(), "", node.ID, "v1.2.0", store.UpgradeStatePending, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateAgentUpgradeStateForInstance(context.Background(), "", up.ID, store.UpgradeStateSucceeded, "ok", true); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(http.MethodGet, "/api/nodes/1/upgrade", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get upgrade status=%d body=%s", rec.Code, rec.Body.String())
	}
	var upResp struct {
		Upgrade store.AgentUpgrade `json:"upgrade"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &upResp); err != nil {
		t.Fatal(err)
	}
	if upResp.Upgrade.State != store.UpgradeStateSucceeded {
		t.Fatalf("expected succeeded, got %s", upResp.Upgrade.State)
	}

	rec = doJSON(http.MethodGet, "/api/nodes/1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get node detail status=%d", rec.Code)
	}
	var detailResp struct {
		UpgradeState string `json:"upgrade_state"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detailResp); err != nil {
		t.Fatal(err)
	}
	if detailResp.UpgradeState != store.UpgradeStateSucceeded {
		t.Fatalf("expected node upgrade_state=succeeded, got %q", detailResp.UpgradeState)
	}
}
