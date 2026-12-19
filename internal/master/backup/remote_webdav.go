package backup

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/safehttp"
)

const webdavPropfindBody = `<?xml version="1.0" encoding="utf-8" ?>
<D:propfind xmlns:D="DAV:">
  <D:prop>
    <D:displayname/>
    <D:getcontentlength/>
    <D:getlastmodified/>
    <D:resourcetype/>
  </D:prop>
</D:propfind>`

// webdavClient 使用标准 HTTP（PUT/PROPFIND/DELETE/GET/MKCOL）实现 WebDAV 远程存储。
type webdavClient struct {
	baseURL  *url.URL
	subPath  string // 去除首尾 '/'
	username string
	password string
	httpCli  *http.Client
}

func newWebDAVClient(cfg RemoteSettings) (*webdavClient, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid webdav endpoint", ErrInvalidSettings)
	}
	client := safehttp.NewClient(safehttp.Options{
		Timeout:        10 * time.Minute,
		AllowPrivateIP: cfg.AllowPrivateIP,
		AllowLoopback:  cfg.AllowPrivateIP,
		MaxRedirects:   3,
	})
	// 保留 safehttp 的跳数和协议限制，逐跳禁止 Basic 认证从 TLS 降级到明文。
	checkRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("%w: webdav redirect requires https", safehttp.ErrInvalidScheme)
		}
		return checkRedirect(req, via)
	}
	return &webdavClient{
		baseURL:  u,
		subPath:  strings.Trim(strings.TrimSpace(cfg.Path), "/"),
		username: strings.TrimSpace(cfg.AccessKey),
		password: cfg.SecretKey,
		httpCli:  client,
	}, nil
}

func (c *webdavClient) setAuth(req *http.Request) {
	if c.username != "" || c.password != "" {
		req.SetBasicAuth(c.username, c.password)
	}
}

func (c *webdavClient) targetURL(parts ...string) string {
	u := *c.baseURL
	base := strings.TrimRight(u.Path, "/")
	all := make([]string, 0, len(parts)+2)
	if base != "" {
		all = append(all, strings.TrimLeft(base, "/"))
	}
	if c.subPath != "" {
		all = append(all, c.subPath)
	}
	for _, p := range parts {
		p = strings.Trim(p, "/")
		if p != "" {
			all = append(all, p)
		}
	}
	if len(all) == 0 {
		u.Path = "/"
	} else {
		u.Path = "/" + strings.Join(all, "/")
	}
	return u.String()
}

func (c *webdavClient) ensureDir(ctx context.Context) error {
	if c.subPath == "" {
		return nil
	}
	segs := strings.Split(c.subPath, "/")
	u := *c.baseURL
	cur := strings.TrimRight(u.Path, "/")
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		cur = cur + "/" + seg
		dirURL := *c.baseURL
		dirURL.Path = cur + "/"
		req, err := http.NewRequestWithContext(ctx, "MKCOL", dirURL.String(), nil)
		if err != nil {
			return fmt.Errorf("webdav mkcol build request: %w", err)
		}
		c.setAuth(req)
		resp, err := c.httpCli.Do(req)
		if err != nil {
			return fmt.Errorf("webdav mkcol %s: %w", cur, err)
		}
		resp.Body.Close()
		// 201 Created, 405 Method Not Allowed (已存在), 200/301/302 (已存在), 409 可能父级问题
		switch resp.StatusCode {
		case http.StatusCreated, http.StatusOK, http.StatusNoContent,
			http.StatusMethodNotAllowed, http.StatusMovedPermanently, http.StatusFound:
		default:
			return fmt.Errorf("webdav mkcol %s: status %d", cur, resp.StatusCode)
		}
	}
	return nil
}

func (c *webdavClient) Put(ctx context.Context, name string, f *os.File, size int64, _ string) error {
	if err := c.ensureDir(ctx); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("webdav put seek: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.targetURL(name), io.NopCloser(f))
	if err != nil {
		return fmt.Errorf("webdav put build request: %w", err)
	}
	c.setAuth(req)
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("webdav put %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("webdav put %s: status %d: %s", name, resp.StatusCode, truncateRemoteErrBody(body))
	}
	return nil
}

type davMultistatus struct {
	Responses []davResponse `xml:"response"`
}

type davResponse struct {
	Href      string        `xml:"href"`
	Propstats []davPropstat `xml:"propstat"`
}

type davPropstat struct {
	Prop   davProp `xml:"prop"`
	Status string  `xml:"status"`
}

type davProp struct {
	DisplayName   string `xml:"displayname"`
	ContentLength string `xml:"getcontentlength"`
	LastModified  string `xml:"getlastmodified"`
	ResourceType  struct {
		Collection *struct{} `xml:"collection"`
	} `xml:"resourcetype"`
}

func (c *webdavClient) List(ctx context.Context) ([]RemoteFile, error) {
	dirURL := c.targetURL()
	if !strings.HasSuffix(dirURL, "/") {
		dirURL += "/"
	}
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", dirURL, strings.NewReader(webdavPropfindBody))
	if err != nil {
		return nil, fmt.Errorf("webdav propfind build request: %w", err)
	}
	c.setAuth(req)
	req.Header.Set("Depth", "1")
	req.Header.Set("Content-Type", "application/xml; charset=utf-8")

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("webdav propfind: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("webdav propfind read: %w", readErr)
	}
	if resp.StatusCode == http.StatusNotFound {
		return []RemoteFile{}, nil
	}
	if resp.StatusCode != http.StatusMultiStatus && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		return nil, fmt.Errorf("webdav propfind: status %d: %s", resp.StatusCode, truncateRemoteErrBody(body))
	}

	var ms davMultistatus
	if err := xml.Unmarshal(body, &ms); err != nil {
		return nil, fmt.Errorf("webdav propfind parse xml: %w", err)
	}

	files := make([]RemoteFile, 0, len(ms.Responses))
	for _, r := range ms.Responses {
		var chosen *davProp
		for i := range r.Propstats {
			ps := &r.Propstats[i]
			if ps.Status == "" || strings.Contains(ps.Status, " 200 ") {
				chosen = &ps.Prop
				break
			}
		}
		if chosen == nil {
			continue
		}
		if chosen.ResourceType.Collection != nil {
			continue
		}
		href := strings.TrimRight(strings.TrimSpace(r.Href), "/")
		if decoded, err := url.PathUnescape(href); err == nil {
			href = decoded
		}
		name := path.Base(href)
		if name == "" || name == "." || name == "/" {
			name = strings.TrimSpace(chosen.DisplayName)
		}
		typ, ok := remoteBackupType(name)
		if !ok {
			continue
		}
		size, _ := strconv.ParseInt(strings.TrimSpace(chosen.ContentLength), 10, 64)
		var updatedAt int64
		if lm := strings.TrimSpace(chosen.LastModified); lm != "" {
			if t, err := http.ParseTime(lm); err == nil {
				updatedAt = t.Unix()
			} else if t, err := time.Parse(time.RFC3339, lm); err == nil {
				updatedAt = t.Unix()
			}
		}
		files = append(files, RemoteFile{
			Name:      name,
			Size:      size,
			UpdatedAt: updatedAt,
			Type:      typ,
		})
	}
	sortRemoteFiles(files)
	return files, nil
}

func (c *webdavClient) Get(ctx context.Context, name string) (io.ReadCloser, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.targetURL(name), nil)
	if err != nil {
		return nil, 0, fmt.Errorf("webdav get build request: %w", err)
	}
	c.setAuth(req)
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("webdav get %s: %w", name, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, 0, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, 0, fmt.Errorf("webdav get %s: status %d: %s", name, resp.StatusCode, truncateRemoteErrBody(body))
	}
	return resp.Body, resp.ContentLength, nil
}

func (c *webdavClient) Delete(ctx context.Context, name string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.targetURL(name), nil)
	if err != nil {
		return fmt.Errorf("webdav delete build request: %w", err)
	}
	c.setAuth(req)
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("webdav delete %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("webdav delete %s: status %d: %s", name, resp.StatusCode, truncateRemoteErrBody(body))
}

func (c *webdavClient) Test(ctx context.Context) error {
	if err := c.ensureDir(ctx); err != nil {
		return err
	}
	tok, err := randomHex(6)
	if err != nil {
		return err
	}
	probeName := ".zproxy-probe-" + tok
	payload := []byte("zproxy-remote-backup-probe")

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.targetURL(probeName), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	c.setAuth(req)
	req.ContentLength = int64(len(payload))
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("webdav probe put failed: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webdav probe put failed: status %d", resp.StatusCode)
	}
	if err := c.Delete(ctx, probeName); err != nil {
		return fmt.Errorf("webdav probe delete failed: %w", err)
	}
	return nil
}
