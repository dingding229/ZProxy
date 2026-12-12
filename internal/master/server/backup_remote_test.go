package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestWebDAVServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	files := make(map[string][]byte)
	modTimes := make(map[string]time.Time)

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "dav-u" || p != "dav-p" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		clean := "/" + strings.Trim(r.URL.Path, "/")
		switch r.Method {
		case "MKCOL":
			w.WriteHeader(http.StatusCreated)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			files[clean] = b
			modTimes[clean] = time.Now().UTC()
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			mu.Lock()
			b, exists := files[clean]
			mu.Unlock()
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		case http.MethodDelete:
			mu.Lock()
			delete(files, clean)
			delete(modTimes, clean)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "PROPFIND":
			mu.Lock()
			prefix := clean
			if !strings.HasSuffix(prefix, "/") {
				prefix += "/"
			}
			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">`)
			for fp, b := range files {
				if !strings.HasPrefix(fp, prefix) {
					continue
				}
				rel := strings.TrimPrefix(fp, prefix)
				if strings.Contains(rel, "/") {
					continue
				}
				fmt.Fprintf(&sb, `<D:response><D:href>%s</D:href><D:propstat><D:prop><D:displayname>%s</D:displayname><D:getcontentlength>%d</D:getcontentlength><D:getlastmodified>%s</D:getlastmodified><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`,
					fp, path.Base(fp), len(b), modTimes[fp].Format(http.TimeFormat))
			}
			sb.WriteString(`</D:multistatus>`)
			mu.Unlock()
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = w.Write([]byte(sb.String()))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
}

func TestBackupRemoteAPIFlow(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	davSrv := newTestWebDAVServer(t)
	defer davSrv.Close()

	doJSON := func(method, p string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, p, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. PUT remote settings -> secrets masked as ***
	rr := doJSON(http.MethodPut, "/api/backups/remote/settings", map[string]any{
		"enabled":          true,
		"type":             "webdav",
		"endpoint":         davSrv.URL + "/dav",
		"path":             "zproxy",
		"access_key":       "dav-u",
		"secret_key":       "dav-p",
		"passphrase":       "backup-passphrase-123",
		"keep":             14,
		"allow_private_ip": true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("put remote settings: %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "dav-p") || strings.Contains(rr.Body.String(), "backup-passphrase-123") {
		t.Fatalf("secrets leaked in response: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"secret_key":"***"`) || !strings.Contains(rr.Body.String(), `"passphrase":"***"`) {
		t.Fatalf("expected *** masked secrets, got: %s", rr.Body.String())
	}

	// 2. Test connection using saved settings (and submitting ***)
	rr = doJSON(http.MethodPost, "/api/backups/remote/test", map[string]any{
		"secret_key": "***",
		"passphrase": "***",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("test remote: %d %s", rr.Code, rr.Body.String())
	}

	// 3. Create local backup, upload to remote, list remote files
	if err := st.SetSetting(t.Context(), "bkr1_marker", "v1"); err != nil {
		t.Fatalf("set marker: %v", err)
	}
	rr = doJSON(http.MethodPost, "/api/backups", map[string]any{})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create backup: %d %s", rr.Code, rr.Body.String())
	}
	var createResp struct {
		File struct {
			Name string `json:"name"`
		} `json:"file"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &createResp)

	// 等待 CreateBackup 触发的异步自动上传真正完成（last_remote_upload.file 匹配且 remote_uploading=false），
	// 避免高负载下后台协程尚未开始时轮询提前退出，导致后续手动上传撞上 409 backup_busy。
	uploadWaitDeadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(uploadWaitDeadline) {
		stRR := doJSON(http.MethodGet, "/api/backups", nil)
		if stRR.Code == http.StatusOK {
			var stResp struct {
				RemoteUploading  bool `json:"remote_uploading"`
				LastRemoteUpload *struct {
					File string `json:"file"`
				} `json:"last_remote_upload"`
			}
			if json.Unmarshal(stRR.Body.Bytes(), &stResp) == nil &&
				!stResp.RemoteUploading &&
				stResp.LastRemoteUpload != nil &&
				stResp.LastRemoteUpload.File == createResp.File.Name {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	rr = doJSON(http.MethodPost, "/api/backups/remote/upload", map[string]any{
		"name": createResp.File.Name,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("manual remote upload: %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodGet, "/api/backups/remote/files", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list remote files: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Files []struct {
			Name string `json:"name"`
		} `json:"files"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Files) == 0 {
		t.Fatalf("expected remote files, got empty: %s", rr.Body.String())
	}
	remoteName := listResp.Files[0].Name

	// 4. Mutate DB, wrong admin password -> 403, valid admin password -> restores v1
	if err := st.SetSetting(t.Context(), "bkr1_marker", "v2"); err != nil {
		t.Fatalf("set marker v2: %v", err)
	}
	rr = doJSON(http.MethodPost, "/api/backups/remote/restore", map[string]any{
		"name":     remoteName,
		"password": "wrong-admin-password",
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong password, got %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodPost, "/api/backups/remote/restore", map[string]any{
		"name":     remoteName,
		"password": "adminpass",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("remote restore: %d %s", rr.Code, rr.Body.String())
	}
	got, err := st.GetSetting(t.Context(), "bkr1_marker")
	if err != nil || got != "v1" {
		t.Fatalf("expected bkr1_marker=v1 after remote restore, got %q err=%v", got, err)
	}
}
