package backup

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"zproxy/internal/master/safehttp"
)

// RemoteFile 描述远端存储上的单个加密备份文件。
type RemoteFile struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	UpdatedAt int64  `json:"updated_at"`
	Type      string `json:"type"` // "auto" 或 "manual"
}

// RemoteStore 抽象远程备份目标（S3 兼容 / WebDAV）。
type RemoteStore interface {
	Put(ctx context.Context, name string, f *os.File, size int64, sha256Hex string) error
	List(ctx context.Context) ([]RemoteFile, error)
	Get(ctx context.Context, name string) (io.ReadCloser, int64, error)
	Delete(ctx context.Context, name string) error
	Test(ctx context.Context) error
}

// ValidRemoteFilename 严格校验远端加密备份文件名（必须为 <有效本地备份名>.zenc）。
func ValidRemoteFilename(name string) bool {
	if !strings.HasSuffix(name, encSuffix) {
		return false
	}
	return ValidFilename(strings.TrimSuffix(name, encSuffix))
}

func remoteBackupType(name string) (string, bool) {
	if !strings.HasSuffix(name, encSuffix) {
		return "", false
	}
	return BackupType(strings.TrimSuffix(name, encSuffix))
}

const defaultS3MaxListPages = 1000

// s3Client 使用标准库 HTTP + 手写 SigV4 实现 S3 兼容存储（AWS S3 / Cloudflare R2 / MinIO）。
type s3Client struct {
	endpoint     *url.URL
	region       string
	bucket       string
	prefix       string // 去除首尾 '/'，非空时对象 key 为 prefix + "/" + name
	pathStyle    bool
	accessKey    string
	secretKey    string
	httpCli      *http.Client
	maxListPages int
	now       func() time.Time
}

func newS3Client(cfg RemoteSettings, nowFn func() time.Time) (*s3Client, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid s3 endpoint", ErrInvalidSettings)
	}
	bucket := strings.TrimSpace(cfg.Bucket)
	if bucket == "" || strings.ContainsAny(bucket, "/ \t\r\n") {
		return nil, fmt.Errorf("%w: invalid s3 bucket", ErrInvalidSettings)
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &s3Client{
		endpoint:  u,
		region:    region,
		bucket:    bucket,
		prefix:    strings.Trim(strings.TrimSpace(cfg.Path), "/"),
		pathStyle: cfg.PathStyle,
		accessKey: strings.TrimSpace(cfg.AccessKey),
		secretKey: cfg.SecretKey,
		httpCli: safehttp.NewClient(safehttp.Options{
			Timeout:        10 * time.Minute,
			AllowPrivateIP: cfg.AllowPrivateIP,
			AllowLoopback:  cfg.AllowPrivateIP,
			MaxRedirects:   3,
		}),
		now: nowFn,
	}, nil
}

func (c *s3Client) objectKey(name string) string {
	if c.prefix == "" {
		return name
	}
	return c.prefix + "/" + name
}

func (c *s3Client) buildURL(key string, query url.Values) (*url.URL, string) {
	u := *c.endpoint
	basePath := strings.TrimRight(u.Path, "/")
	if c.pathStyle {
		if key == "" {
			u.Path = basePath + "/" + c.bucket
		} else {
			u.Path = basePath + "/" + c.bucket + "/" + strings.TrimLeft(key, "/")
		}
	} else {
		u.Host = c.bucket + "." + u.Host
		if key == "" {
			u.Path = basePath + "/"
		} else {
			u.Path = basePath + "/" + strings.TrimLeft(key, "/")
		}
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	} else {
		u.RawQuery = ""
	}
	return &u, u.Host
}

func (c *s3Client) Put(ctx context.Context, name string, f *os.File, size int64, hashHex string) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("s3 put seek: %w", err)
	}
	u, host := c.buildURL(c.objectKey(name), nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), io.NopCloser(f))
	if err != nil {
		return fmt.Errorf("s3 put build request: %w", err)
	}
	req.Host = host
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	if hashHex == "" {
		hashHex = "UNSIGNED-PAYLOAD"
	}
	signAWSV4(req, c.accessKey, c.secretKey, c.region, "s3", hashHex, c.now())

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("s3 put %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("s3 put %s: status %d: %s", name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

type s3ListBucketResult struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		Size         int64  `xml:"Size"`
	} `xml:"Contents"`
}

func (c *s3Client) List(ctx context.Context) ([]RemoteFile, error) {
	listPrefix := ""
	if c.prefix != "" {
		listPrefix = c.prefix + "/"
	}

	maxPages := c.maxListPages
	if maxPages <= 0 {
		maxPages = defaultS3MaxListPages
	}

	var files []RemoteFile
	contToken := ""
	seenTokens := make(map[string]struct{})
	incomplete := false
	for page := 0; page < maxPages; page++ {
		q := url.Values{}
		q.Set("list-type", "2")
		q.Set("delimiter", "/")
		if listPrefix != "" {
			q.Set("prefix", listPrefix)
		}
		if contToken != "" {
			q.Set("continuation-token", contToken)
		}
		u, host := c.buildURL("", q)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("s3 list build request: %w", err)
		}
		req.Host = host
		signAWSV4(req, c.accessKey, c.secretKey, c.region, "s3", sigV4EmptyHash, c.now())

		resp, err := c.httpCli.Do(req)
		if err != nil {
			return nil, fmt.Errorf("s3 list: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("s3 list read: %w", readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("s3 list: status %d: %s", resp.StatusCode, truncateRemoteErrBody(body))
		}
		var parsed s3ListBucketResult
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("s3 list parse xml: %w", err)
		}
		for _, item := range parsed.Contents {
			rel := item.Key
			if listPrefix != "" {
				if !strings.HasPrefix(rel, listPrefix) {
					continue
				}
				rel = strings.TrimPrefix(rel, listPrefix)
			}
			// 忽略子目录对象，只列当前前缀下的备份文件
			if strings.Contains(rel, "/") {
				continue
			}
			name := path.Base(rel)
			typ, ok := remoteBackupType(name)
			if !ok {
				continue
			}
			var updatedAt int64
			if t, err := time.Parse(time.RFC3339Nano, item.LastModified); err == nil {
				updatedAt = t.Unix()
			} else if t, err := time.Parse(time.RFC3339, item.LastModified); err == nil {
				updatedAt = t.Unix()
			}
			files = append(files, RemoteFile{
				Name:      name,
				Size:      item.Size,
				UpdatedAt: updatedAt,
				Type:      typ,
			})
		}
		if !parsed.IsTruncated {
			break
		}
		nextTok := parsed.NextContinuationToken
		if nextTok == "" || nextTok == contToken || page == maxPages-1 {
			incomplete = true
			break
		}
		if _, dup := seenTokens[nextTok]; dup {
			incomplete = true
			break
		}
		seenTokens[nextTok] = struct{}{}
		contToken = nextTok
	}

	sortRemoteFiles(files)
	if incomplete {
		return files, ErrRemoteListIncomplete
	}
	return files, nil
}

func (c *s3Client) Get(ctx context.Context, name string) (io.ReadCloser, int64, error) {
	u, host := c.buildURL(c.objectKey(name), nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, fmt.Errorf("s3 get build request: %w", err)
	}
	req.Host = host
	signAWSV4(req, c.accessKey, c.secretKey, c.region, "s3", sigV4EmptyHash, c.now())

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("s3 get %s: %w", name, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, 0, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, 0, fmt.Errorf("s3 get %s: status %d: %s", name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, resp.ContentLength, nil
}

func (c *s3Client) Delete(ctx context.Context, name string) error {
	u, host := c.buildURL(c.objectKey(name), nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), nil)
	if err != nil {
		return fmt.Errorf("s3 delete build request: %w", err)
	}
	req.Host = host
	signAWSV4(req, c.accessKey, c.secretKey, c.region, "s3", sigV4EmptyHash, c.now())

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("s3 delete %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("s3 delete %s: status %d: %s", name, resp.StatusCode, strings.TrimSpace(string(body)))
}

func (c *s3Client) Test(ctx context.Context) error {
	tok, err := randomHex(6)
	if err != nil {
		return err
	}
	probeName := ".zproxy-probe-" + tok
	payload := []byte("zproxy-remote-backup-probe")
	hashHex := sha256Hex(payload)

	tmp, err := os.CreateTemp("", "zproxy-s3-probe-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(payload); err != nil {
		return err
	}

	if err := c.Put(ctx, probeName, tmp, int64(len(payload)), hashHex); err != nil {
		return fmt.Errorf("s3 probe put failed: %w", err)
	}
	if err := c.Delete(ctx, probeName); err != nil {
		return fmt.Errorf("s3 probe delete failed: %w", err)
	}
	return nil
}

func sortRemoteFiles(files []RemoteFile) {
	sort.Slice(files, func(i, j int) bool {
		if files[i].UpdatedAt != files[j].UpdatedAt {
			return files[i].UpdatedAt > files[j].UpdatedAt
		}
		return files[i].Name > files[j].Name
	})
}
