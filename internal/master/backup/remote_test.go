package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
)

// TestSigV4OfficialAWSTestVectors 使用 AWS 官方 S3 SigV4 文档中的三个标准测试向量校验签名实现。
// 参考：https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
func TestSigV4OfficialAWSTestVectors(t *testing.T) {
	const (
		accessKey = "AKIAIOSFODNN7EXAMPLE"
		secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		region    = "us-east-1"
		service   = "s3"
	)
	fixedTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		method   string
		rawURL   string
		headers  map[string]string
		wantAuth string
	}{
		{
			name:   "GET Object with Range",
			method: http.MethodGet,
			rawURL: "https://examplebucket.s3.amazonaws.com/test.txt",
			headers: map[string]string{
				"Range": "bytes=0-9",
			},
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
		},
		{
			name:     "GET Bucket Lifecycle",
			method:   http.MethodGet,
			rawURL:   "https://examplebucket.s3.amazonaws.com/?lifecycle",
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
		},
		{
			name:     "GET Bucket List Objects",
			method:   http.MethodGet,
			rawURL:   "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J",
			wantAuth: "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, tc.rawURL, nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			signAWSV4(req, accessKey, secretKey, region, service, sigV4EmptyHash, fixedTime)
			got := req.Header.Get("Authorization")
			if got != tc.wantAuth {
				t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, tc.wantAuth)
			}
		})
	}
}

func TestEncryptDecryptStreamRoundTripAndTamperDetection(t *testing.T) {
	const pass = "super-secret-passphrase-2026"
	const chunkSz = 4096

	sizes := []int{0, 1, 17, chunkSz - 1, chunkSz, chunkSz + 1, chunkSz*3 + 123}
	for _, sz := range sizes {
		plain := make([]byte, sz)
		if sz > 0 {
			if _, err := io.ReadFull(rand.Reader, plain); err != nil {
				t.Fatalf("rand: %v", err)
			}
		}
		var enc bytes.Buffer
		if err := encryptStreamWithChunkSize(&enc, bytes.NewReader(plain), pass, chunkSz); err != nil {
			t.Fatalf("encrypt sz=%d: %v", sz, err)
		}
		var dec bytes.Buffer
		if err := DecryptStream(&dec, bytes.NewReader(enc.Bytes()), pass); err != nil {
			t.Fatalf("decrypt sz=%d: %v", sz, err)
		}
		if !bytes.Equal(dec.Bytes(), plain) {
			t.Fatalf("round-trip mismatch for sz=%d", sz)
		}
	}

	// 构造 2.5 块密文用于篡改 / 截断 / 错口令测试
	plain := bytes.Repeat([]byte("ZProxy-Backup-Payload-"), 500)
	var enc bytes.Buffer
	if err := encryptStreamWithChunkSize(&enc, bytes.NewReader(plain), pass, chunkSz); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	orig := enc.Bytes()

	// 1. 错误口令
	if err := DecryptStream(io.Discard, bytes.NewReader(orig), "wrong-passphrase"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong passphrase: got %v, want ErrDecryptFailed", err)
	}

	// 2. 篡改魔数
	badMagic := append([]byte(nil), orig...)
	badMagic[0] ^= 0xff
	if err := DecryptStream(io.Discard, bytes.NewReader(badMagic), pass); !errors.Is(err, ErrInvalidEncryptedFormat) {
		t.Fatalf("bad magic: got %v, want ErrInvalidEncryptedFormat", err)
	}

	// 3. 篡改头中的 salt（被 AAD + 密钥派生双重覆盖）
	badHeader := append([]byte(nil), orig...)
	badHeader[20] ^= 0x01
	if err := DecryptStream(io.Discard, bytes.NewReader(badHeader), pass); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered header: got %v, want ErrDecryptFailed", err)
	}

	// 4. 篡改密文载荷字节
	badBody := append([]byte(nil), orig...)
	badBody[encHeaderLen+10] ^= 0x80
	if err := DecryptStream(io.Discard, bytes.NewReader(badBody), pass); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered ciphertext: got %v, want ErrDecryptFailed", err)
	}

	// 5. 截断最后一块（模拟截断攻击）
	truncated := orig[:encHeaderLen+4+chunkSz+16]
	if err := DecryptStream(io.Discard, bytes.NewReader(truncated), pass); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("truncated stream: got %v, want ErrDecryptFailed", err)
	}

	// 6. 尾部拼接垃圾数据
	trailing := append(append([]byte(nil), orig...), 0x00, 0x01)
	if err := DecryptStream(io.Discard, bytes.NewReader(trailing), pass); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("trailing garbage: got %v, want ErrDecryptFailed", err)
	}
}

// mockWebDAV 实现用于单测的内存 WebDAV 服务器（支持 BasicAuth、MKCOL、PUT、PROPFIND、GET、DELETE、故障注入）。
type mockWebDAV struct {
	mu          sync.Mutex
	files       map[string][]byte
	modTimes    map[string]time.Time
	failNextPut atomic.Int32
	user        string
	pass        string
}

func newMockWebDAV(user, pass string) (*mockWebDAV, *httptest.Server) {
	m := &mockWebDAV{
		files:    make(map[string][]byte),
		modTimes: make(map[string]time.Time),
		user:     user,
		pass:     pass,
	}
	srv := httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	return m, srv
}

func (m *mockWebDAV) serveHTTP(w http.ResponseWriter, r *http.Request) {
	u, p, ok := r.BasicAuth()
	if !ok || u != m.user || p != m.pass {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	cleanPath := "/" + strings.Trim(r.URL.Path, "/")

	switch r.Method {
	case "MKCOL":
		w.WriteHeader(http.StatusCreated)
	case http.MethodPut:
		if m.failNextPut.Add(-1) >= 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("transient error"))
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.files[cleanPath] = data
		// WebDAV 的 HTTP 日期只有秒精度。固定为同一秒，覆盖连续上传及重传旧文件的保留边界。
		m.modTimes[cleanPath] = time.Date(2026, 12, 10, 4, 2, 0, 0, time.UTC)
		m.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	case http.MethodGet:
		m.mu.Lock()
		data, exists := m.files[cleanPath]
		m.mu.Unlock()
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	case http.MethodDelete:
		m.mu.Lock()
		delete(m.files, cleanPath)
		delete(m.modTimes, cleanPath)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case "PROPFIND":
		m.mu.Lock()
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">`)
		prefix := cleanPath
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		// 目录自身
		fmt.Fprintf(&b, `<D:response><D:href>%s</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`, prefix)
		for fp, data := range m.files {
			if !strings.HasPrefix(fp, prefix) {
				continue
			}
			rel := strings.TrimPrefix(fp, prefix)
			if strings.Contains(rel, "/") {
				continue
			}
			mt := m.modTimes[fp].Format(http.TimeFormat)
			fmt.Fprintf(&b, `<D:response><D:href>%s</D:href><D:propstat><D:prop><D:displayname>%s</D:displayname><D:getcontentlength>%d</D:getcontentlength><D:getlastmodified>%s</D:getlastmodified><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`,
				fp, path.Base(fp), len(data), mt)
		}
		b.WriteString(`</D:multistatus>`)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusMultiStatus)
		_, _ = w.Write([]byte(b.String()))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type captureEmitter struct {
	mu     sync.Mutex
	events []alerts.Event
}

func (c *captureEmitter) Emit(_ context.Context, ev alerts.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func TestWebDAVRemoteUploadRetryPruneRestoreAndAlerts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	if _, err := st.CreateAdmin(ctx, "admin", "dummy-hash"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if err := st.SetSetting(ctx, "test_marker", "before-change"); err != nil {
		t.Fatalf("set marker: %v", err)
	}

	dav, davSrv := newMockWebDAV("davuser", "davsecret")
	defer davSrv.Close()

	clk := time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC)
	svc := NewService(st, dir, nil,
		WithNow(func() time.Time { return clk }),
		WithRetryBaseDelay(10*time.Millisecond),
	)

	// 1. 保存远程 WebDAV 设置并测试连接
	cfg := RemoteSettings{
		Enabled:        true,
		Type:           RemoteTypeWebDAV,
		Endpoint:       davSrv.URL + "/dav",
		AllowPrivateIP: true,
		Path:           "zproxy/backups",
		AccessKey:      "davuser",
		SecretKey:      "davsecret",
		Passphrase:     "my-strong-passphrase",
		Keep:           2,
	}
	if err := svc.SaveRemoteSettings(ctx, cfg); err != nil {
		t.Fatalf("SaveRemoteSettings: %v", err)
	}
	// 验证提交 "***" 保留原凭据与口令
	masked := cfg.Masked()
	if masked.SecretKey != "***" || masked.Passphrase != "***" {
		t.Fatalf("expected masked secrets, got %+v", masked)
	}
	if err := svc.SaveRemoteSettings(ctx, masked); err != nil {
		t.Fatalf("SaveRemoteSettings with ***: %v", err)
	}
	reloaded, err := svc.LoadRemoteSettings(ctx)
	if err != nil || reloaded.SecretKey != "davsecret" || reloaded.Passphrase != "my-strong-passphrase" {
		t.Fatalf("secrets were not preserved: %+v err=%v", reloaded, err)
	}

	if _, err := svc.TestRemote(ctx, nil); err != nil {
		t.Fatalf("TestRemote: %v", err)
	}

	// 2. 注入前 2 次 PUT 临时失败，验证重试成功并自动上传
	dav.failNextPut.Store(2)
	fi1, err := svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup 1: %v", err)
	}
	lastUp, _ := svc.LoadLastRemoteUpload(ctx)
	if lastUp == nil || !lastUp.Success || lastUp.File != fi1.Name {
		t.Fatalf("expected successful remote upload after retries, got %+v", lastUp)
	}

	// 3. 再产生 2 份备份，验证远程保留 keep=2 自动清理最旧备份
	if err := st.SetSetting(ctx, "test_marker", "after-change"); err != nil {
		t.Fatalf("set marker 2: %v", err)
	}
	clk = clk.Add(time.Minute)
	fi2, err := svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup 2: %v", err)
	}
	clk = clk.Add(time.Minute)
	fi3, err := svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup 3: %v", err)
	}
	remoteFiles, err := svc.ListRemote(ctx)
	if err != nil {
		t.Fatalf("ListRemote: %v", err)
	}
	if len(remoteFiles) != 2 || remoteFiles[0].Name != fi3.Name+encSuffix || remoteFiles[1].Name != fi2.Name+encSuffix {
		t.Fatalf("expected only backups 3 and 2 after prune, got %+v", remoteFiles)
	}

	// 4. 从远程恢复第一份备份（重新上传 fi1 以便恢复到 before-change 状态）
	if _, err := svc.UploadLocalToRemote(ctx, fi1.Name); err != nil {
		t.Fatalf("UploadLocalToRemote fi1: %v", err)
	}
	remoteFiles, err = svc.ListRemote(ctx)
	if err != nil {
		t.Fatalf("ListRemote after reupload: %v", err)
	}
	if len(remoteFiles) != 2 || remoteFiles[0].Name != fi3.Name+encSuffix || remoteFiles[1].Name != fi1.Name+encSuffix {
		t.Fatalf("same-second reupload should retain backups 3 and 1, got %+v", remoteFiles)
	}
	if _, err := svc.RestoreFromRemote(ctx, fi1.Name+encSuffix, ""); err != nil {
		t.Fatalf("RestoreFromRemote: %v", err)
	}
	marker, err := st.GetSetting(ctx, "test_marker")
	if err != nil || marker != "before-change" {
		t.Fatalf("expected test_marker=before-change after remote restore, got %q err=%v", marker, err)
	}

	// 5. 连续失败超过重试次数时发出 backup_upload_failed 告警
	emitter := &captureEmitter{}
	alerts.SetDefault(emitter)
	defer alerts.SetDefault(nil)

	dav.failNextPut.Store(10)
	if _, err := svc.UploadLocalToRemote(ctx, fi1.Name); err == nil {
		t.Fatalf("expected upload error when server keeps failing")
	}
	emitter.mu.Lock()
	defer emitter.mu.Unlock()
	found := false
	for _, ev := range emitter.events {
		if ev.Type == alerts.EventBackupUploadFailed {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected %s alert event, got %+v", alerts.EventBackupUploadFailed, emitter.events)
	}
}
