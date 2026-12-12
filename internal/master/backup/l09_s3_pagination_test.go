package backup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func newPaginatedS3Mock(t *testing.T, totalPages int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var deleteCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		pageIdx := 0
		if tok := r.URL.Query().Get("continuation-token"); tok != "" {
			n, err := strconv.Atoi(tok)
			if err != nil {
				http.Error(w, "bad token", http.StatusBadRequest)
				return
			}
			pageIdx = n
		}
		isTruncated := pageIdx+1 < totalPages
		nextTok := ""
		if isTruncated {
			nextTok = strconv.Itoa(pageIdx + 1)
		}
		ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(pageIdx) * time.Minute)
		name := fmt.Sprintf("zproxy-%s.db.gz.zenc", ts.Format(backupClockFormat))
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>%t</IsTruncated>
  <NextContinuationToken>%s</NextContinuationToken>
  <Contents>
    <Key>backups/%s</Key>
    <LastModified>%s</LastModified>
    <Size>1234</Size>
  </Contents>
</ListBucketResult>`, isTruncated, nextTok, name, ts.Format(time.RFC3339))
	}))
	t.Cleanup(srv.Close)
	return srv, &deleteCalls
}

func newTestS3Client(t *testing.T, rawURL string, maxPages int) *s3Client {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	return &s3Client{
		endpoint:     u,
		region:       "us-east-1",
		bucket:       "test-bucket",
		prefix:       "backups",
		pathStyle:    true,
		accessKey:    "ak",
		secretKey:    "sk",
		httpCli:      &http.Client{Timeout: 5 * time.Second},
		maxListPages: maxPages,
		now:          time.Now,
	}
}

// TestL09_S3ListContinuesBeyond50Pages 验证 L09：
// 超过 50 页的 S3 对象列表会继续分页并完整返回所有备份（旧代码在 50 页静默截断）。
func TestL09_S3ListContinuesBeyond50Pages(t *testing.T) {
	srv, _ := newPaginatedS3Mock(t, 55)
	cli := newTestS3Client(t, srv.URL, 0) // 使用默认上限（1000 页）

	files, err := cli.List(context.Background())
	if err != nil {
		t.Fatalf("List 55 pages: unexpected err=%v", err)
	}
	if len(files) != 55 {
		t.Fatalf("List 55 pages: got %d files, want 55", len(files))
	}
}

// TestL09_S3ListIncompleteSkipsPruneDelete 验证 L09：
// 达到分页上限仍被截断时返回显式 ErrRemoteListIncomplete，且 pruneRemoteFiles 不得执行任何删除。
func TestL09_S3ListIncompleteSkipsPruneDelete(t *testing.T) {
	srv, deleteCalls := newPaginatedS3Mock(t, 5)
	cli := newTestS3Client(t, srv.URL, 3) // 最多 3 页，触发截断

	files, err := cli.List(context.Background())
	if !errors.Is(err, ErrRemoteListIncomplete) {
		t.Fatalf("List truncated err = %v, want ErrRemoteListIncomplete", err)
	}
	if len(files) != 3 {
		t.Fatalf("expected 3 partial files, got %d", len(files))
	}

	if err := pruneRemoteFiles(context.Background(), cli, 1); !errors.Is(err, ErrRemoteListIncomplete) {
		t.Fatalf("pruneRemoteFiles err = %v, want ErrRemoteListIncomplete", err)
	}
	if got := deleteCalls.Load(); got != 0 {
		t.Fatalf("pruneRemoteFiles must NOT delete any objects when list is incomplete, got %d deletes", got)
	}
}
