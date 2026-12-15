package ipgeo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	ip2regionCommitsAPI = "https://api.github.com/repos/lionsoul2014/ip2region/commits?path=data&per_page=1"
	ip2regionRawBase    = "https://raw.githubusercontent.com/lionsoul2014/ip2region/"
	dbipCommitsAPI      = "https://api.github.com/repos/sapics/ip-location-db/commits?per_page=1"
	dbipRawBase         = "https://raw.githubusercontent.com/sapics/ip-location-db/"
)

var (
	sha40Regex   = regexp.MustCompile(`^[a-f0-9]{40}$`)
	versionRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

type activePointer struct {
	Current  string `json:"current"`
	Previous string `json:"previous,omitempty"`
}

type versionMeta struct {
	Version       string            `json:"version"`
	IP2RegionVer  string            `json:"ip2region_version"`
	IP2RegionDate string            `json:"ip2region_date"`
	CountryVer    string            `json:"country_version,omitempty"`
	CountryDate   string            `json:"country_date,omitempty"`
	ASNVer        string            `json:"asn_version"`
	ASNDate       string            `json:"asn_date"`
	UpdatedAt     int64             `json:"updated_at"`
	Hashes        map[string]string `json:"sha256"`
}

type downloadedBundle struct {
	Version       string
	IP2RegionVer  string
	IP2RegionDate string
	CountryVer    string
	CountryDate   string
	ASNVer        string
	ASNDate       string
	Files         map[string][]byte // filename -> raw (uncompressed) bytes
}

func (s *Service) ipgeoRoot() string {
	return filepath.Join(s.dataDir, "ipgeo")
}

func (s *Service) readActivePointer() (activePointer, error) {
	b, err := os.ReadFile(filepath.Join(s.ipgeoRoot(), "active.json"))
	if err != nil {
		return activePointer{}, err
	}
	var ptr activePointer
	if err := json.Unmarshal(b, &ptr); err != nil {
		return activePointer{}, err
	}
	if !versionRegex.MatchString(ptr.Current) {
		return activePointer{}, errors.New("ipgeo: invalid active current version")
	}
	if ptr.Previous != "" && !versionRegex.MatchString(ptr.Previous) {
		return activePointer{}, errors.New("ipgeo: invalid active previous version")
	}
	return ptr, nil
}

func (s *Service) loadVersionDir(ver string) (*dataset, error) {
	verDir := filepath.Join(s.ipgeoRoot(), ver)
	mb, err := os.ReadFile(filepath.Join(verDir, "metadata.json"))
	if err != nil {
		return nil, err
	}
	var meta versionMeta
	if err := json.Unmarshal(mb, &meta); err != nil {
		return nil, err
	}
	countryVer := meta.CountryVer
	countryDate := meta.CountryDate
	if countryVer == "" {
		countryVer = meta.ASNVer
	}
	if countryDate == "" {
		countryDate = meta.ASNDate
	}
	ds, err := loadDatasetFromDir(verDir, "downloaded", meta.IP2RegionVer, meta.IP2RegionDate, countryVer, countryDate, meta.ASNVer, meta.ASNDate, meta.Hashes, true, s.dataDir)
	if err != nil {
		return nil, err
	}
	ds.version = ver
	// 兼容旧版已下载目录（尚无 dbip-country 文件）：从镜像内置目录补齐 country 数据，确保升级或回滚后立即生效且不报不可用。
	if !ds.country.HasData() && s.bundledDir != "" {
		if cTbl, cSize, cErrs := loadCountryFromDir(s.bundledDir, parseChecksums(bundledChecksums), false); cTbl != nil && cTbl.HasData() {
			ds.country = cTbl
			for i := range ds.sources {
				if ds.sources[i].Key == "dbip_country" {
					ds.sources[i].Origin = "bundled"
					ds.sources[i].Version = bundledDBIPVer
					ds.sources[i].Date = bundledDBIPDate
					ds.sources[i].SizeBytes = cSize
				}
			}
			if s.log != nil {
				s.log.Info("supplemented dbip-country from bundled dir for legacy downloaded version", "version", ver)
			}
		} else if len(cErrs) > 0 && s.log != nil {
			s.log.Warn("failed to supplement dbip-country from bundled dir", "version", ver, "err", errors.Join(cErrs...))
		}
	}
	return ds, nil
}

func (s *Service) loadActiveFromDataDir() (*dataset, error) {
	ptr, err := s.readActivePointer()
	if err != nil {
		return nil, err
	}
	if ds, err := s.loadVersionDir(ptr.Current); err == nil && ds.available() {
		return ds, nil
	} else if ptr.Previous != "" {
		s.log.Warn("ipgeo current version failed to load, falling back to previous", "current", ptr.Current, "previous", ptr.Previous, "err", err)
		return s.loadVersionDir(ptr.Previous)
	} else {
		return nil, err
	}
}

// ErrUpdateBusy 表示已有 IPGeo 更新任务正在进行。
var ErrUpdateBusy = errors.New("ipgeo: update already in progress")

// Update 从上游拉取最新版本，校验 SHA-256 与格式后原子切换到 dataDir/ipgeo/<version>/，并保留上一版本供回滚。
func (s *Service) Update(ctx context.Context) (InfoResponse, error) {
	if s.dataDir == "" {
		return s.infoNoLoad(), errors.New("ipgeo: data_dir is not configured")
	}
	if !s.updateMu.TryLock() {
		return s.infoNoLoad(), ErrUpdateBusy
	}
	defer s.updateMu.Unlock()

	var bundle *downloadedBundle
	var err error
	if s.fetchUpstream != nil {
		bundle, err = s.fetchUpstream(ctx)
	} else {
		bundle, err = s.fetchDefaultUpstream(ctx)
	}
	if err != nil {
		return s.infoNoLoad(), fmt.Errorf("ipgeo: fetch upstream: %w", err)
	}
	if s.closed.Load() {
		return s.infoNoLoad(), errors.New("ipgeo: service closed")
	}

	ds, hashes, err := validateBundle(bundle, s.dataDir)
	if err != nil {
		return s.infoNoLoad(), fmt.Errorf("ipgeo: validate upstream bundle: %w", err)
	}
	swapped := false
	defer func() {
		if !swapped && ds != nil {
			ds.closeFiles()
		}
	}()

	ver := bundle.Version
	if ver == "" || !versionRegex.MatchString(ver) {
		ver = fmt.Sprintf("v-%d", s.now().UTC().UnixNano())
	}

	root := s.ipgeoRoot()
	if err := os.MkdirAll(root, 0o750); err != nil {
		return s.infoNoLoad(), fmt.Errorf("ipgeo: mkdir root: %w", err)
	}

	// 若同版本目录已存在，加时间戳后缀避免覆盖当前在用目录
	verDir := filepath.Join(root, ver)
	if _, err := os.Stat(verDir); err == nil {
		ver = fmt.Sprintf("%s-%d", ver, s.now().UTC().Unix())
		verDir = filepath.Join(root, ver)
	}

	stageDir, err := os.MkdirTemp(root, ".stage-*")
	if err != nil {
		return s.infoNoLoad(), fmt.Errorf("ipgeo: mkdir stage: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stageDir)
		}
	}()

	var regionSize, countrySize, asnSize int64
	for name, raw := range bundle.Files {
		var gzBuf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
		if _, err := zw.Write(raw); err != nil {
			return s.infoNoLoad(), err
		}
		if err := zw.Close(); err != nil {
			return s.infoNoLoad(), err
		}
		if err := writeFileAtomic(filepath.Join(stageDir, name+".gz"), gzBuf.Bytes(), 0o600); err != nil {
			return s.infoNoLoad(), err
		}
		switch {
		case strings.HasSuffix(name, ".xdb"):
			regionSize += int64(gzBuf.Len())
		case strings.HasPrefix(name, "dbip-country"):
			countrySize += int64(gzBuf.Len())
		default:
			asnSize += int64(gzBuf.Len())
		}
	}

	countryVer := bundle.CountryVer
	countryDate := bundle.CountryDate
	if countryVer == "" {
		countryVer = bundle.ASNVer
	}
	if countryDate == "" {
		countryDate = bundle.ASNDate
	}
	meta := versionMeta{
		Version:       ver,
		IP2RegionVer:  bundle.IP2RegionVer,
		IP2RegionDate: bundle.IP2RegionDate,
		CountryVer:    countryVer,
		CountryDate:   countryDate,
		ASNVer:        bundle.ASNVer,
		ASNDate:       bundle.ASNDate,
		UpdatedAt:     s.now().Unix(),
		Hashes:        hashes,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return s.infoNoLoad(), err
	}
	if err := writeFileAtomic(filepath.Join(stageDir, "metadata.json"), metaBytes, 0o600); err != nil {
		return s.infoNoLoad(), err
	}

	if err := os.Rename(stageDir, verDir); err != nil {
		return s.infoNoLoad(), fmt.Errorf("ipgeo: commit version dir: %w", err)
	}
	committed = true

	var prev string
	if curPtr, err := s.readActivePointer(); err == nil && curPtr.Current != "" && curPtr.Current != ver {
		prev = curPtr.Current
	}
	nextPtr := activePointer{Current: ver, Previous: prev}
	ptrBytes, _ := json.MarshalIndent(nextPtr, "", "  ")
	if err := writeFileAtomic(filepath.Join(root, "active.json"), ptrBytes, 0o600); err != nil {
		return s.infoNoLoad(), fmt.Errorf("ipgeo: write active.json: %w", err)
	}

	ds.version = ver
	for i := range ds.sources {
		switch ds.sources[i].Key {
		case "dbip_country":
			ds.sources[i].SizeBytes = countrySize
		case "ip2region":
			ds.sources[i].SizeBytes = regionSize
		case "dbip_asn":
			ds.sources[i].SizeBytes = asnSize
		}
	}

	s.swapDataset(ds)
	swapped = true

	// 清理旧版本，只保留 current 与 previous
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if e.Name() != nextPtr.Current && e.Name() != nextPtr.Previous {
				_ = os.RemoveAll(filepath.Join(root, e.Name()))
			}
		}
	}

	s.log.Info("ipgeo dataset updated", "version", ver, "previous", prev)
	s.notifyUpdated()
	return s.infoNoLoad(), nil
}

// Rollback 将活动版本原子回滚到上一个保留版本并刷新内存数据集与 LRU。
func (s *Service) Rollback() (InfoResponse, error) {
	if s.dataDir == "" {
		return s.infoNoLoad(), errors.New("ipgeo: data_dir is not configured")
	}
	if !s.updateMu.TryLock() {
		return s.infoNoLoad(), ErrUpdateBusy
	}
	defer s.updateMu.Unlock()

	ptr, err := s.readActivePointer()
	if err != nil || ptr.Previous == "" {
		return s.infoNoLoad(), ErrNoPrevious
	}
	ds, err := s.loadVersionDir(ptr.Previous)
	if err != nil {
		return s.infoNoLoad(), fmt.Errorf("ipgeo: load previous version %s: %w", ptr.Previous, err)
	}
	swapped := false
	defer func() {
		if !swapped && ds != nil {
			ds.closeFiles()
		}
	}()
	nextPtr := activePointer{Current: ptr.Previous, Previous: ptr.Current}
	ptrBytes, _ := json.MarshalIndent(nextPtr, "", "  ")
	if err := writeFileAtomic(filepath.Join(s.ipgeoRoot(), "active.json"), ptrBytes, 0o600); err != nil {
		return s.infoNoLoad(), fmt.Errorf("ipgeo: write active.json on rollback: %w", err)
	}
	s.swapDataset(ds)
	swapped = true
	s.log.Info("ipgeo dataset rolled back", "current", nextPtr.Current, "previous", nextPtr.Previous)
	s.notifyUpdated()
	return s.infoNoLoad(), nil
}

func validateBundle(b *downloadedBundle, fallbackTempDir string) (*dataset, map[string]string, error) {
	if b == nil || len(b.Files) == 0 {
		return nil, nil, errors.New("empty bundle")
	}
	hashes := make(map[string]string, len(b.Files))
	ds := &dataset{}
	ok := false
	defer func() {
		if !ok {
			ds.closeFiles()
		}
	}()
	countryTbl := newCountryTable()
	asnTbl := &asnTable{}
	intern := make(map[string]uint32, 16384)

	for name, raw := range b.Files {
		if len(raw) == 0 || int64(len(raw)) > maxDatasetBytes {
			return nil, nil, fmt.Errorf("file %s invalid size %d", name, len(raw))
		}
		hashes[name] = fmt.Sprintf("%x", sha256.Sum256(raw))
		switch name {
		case "ip2region_v4.xdb":
			s4, err := newXDBSearcherFromReader(bytes.NewReader(raw), false, "", false, fallbackTempDir)
			if err != nil {
				return nil, nil, fmt.Errorf("ip2region_v4.xdb: %w", err)
			}
			ds.v4 = s4
		case "ip2region_v6.xdb":
			s6, err := newXDBSearcherFromReader(bytes.NewReader(raw), true, "", false, fallbackTempDir)
			if err != nil {
				return nil, nil, fmt.Errorf("ip2region_v6.xdb: %w", err)
			}
			ds.v6 = s6
		case "dbip-country-ipv4.csv", "dbip-country-ipv6.csv", "dbip-country-lite.csv":
			if err := countryTbl.appendCSV(bytes.NewReader(raw)); err != nil {
				return nil, nil, fmt.Errorf("%s: %w", name, err)
			}
		case "dbip-asn-ipv4.csv", "dbip-asn-ipv6.csv", "dbip-asn-lite.csv":
			if err := asnTbl.appendCSV(bytes.NewReader(raw), intern); err != nil {
				return nil, nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if len(countryTbl.rawV4) > 0 || len(countryTbl.rawV6) > 0 {
		countryTbl.finalize()
		ds.country = countryTbl
	}
	if len(asnTbl.v4) > 0 || len(asnTbl.v6) > 0 {
		asnTbl.finalize()
		ds.asn = asnTbl
	}
	if !ds.available() {
		return nil, nil, errors.New("bundle contains no usable dataset")
	}

	// 抽查已知公网 IP，防止上游返回空库或异常内容
	if ds.v4 != nil {
		if raw, ok := ds.v4.Search(netip.MustParseAddr("114.114.114.114")); !ok || strings.TrimSpace(raw) == "" {
			return nil, nil, errors.New("ip2region_v4 spot check failed for 114.114.114.114")
		}
	}
	if ds.country != nil && len(ds.country.v4First) > 0 {
		if cc, ok := ds.country.Search(netip.MustParseAddr("8.8.8.8")); !ok || cc == "" {
			return nil, nil, errors.New("dbip-country spot check failed for 8.8.8.8")
		}
	}
	if ds.asn != nil && len(ds.asn.v4) > 0 {
		if asn, _, ok := ds.asn.Search(netip.MustParseAddr("8.8.8.8")); !ok || asn == 0 {
			return nil, nil, errors.New("asn spot check failed for 8.8.8.8")
		}
	}

	countryVer := b.CountryVer
	countryDate := b.CountryDate
	if countryVer == "" {
		countryVer = b.ASNVer
	}
	if countryDate == "" {
		countryDate = b.ASNDate
	}
	countryOrigin := "downloaded"
	if !ds.country.HasData() {
		countryOrigin = "unavailable"
	}
	regionOrigin := "downloaded"
	if ds.v4 == nil && ds.v6 == nil {
		regionOrigin = "unavailable"
	}
	asnOrigin := "downloaded"
	if ds.asn == nil {
		asnOrigin = "unavailable"
	}

	ds.sources = []SourceInfo{
		{
			Key:     "dbip_country",
			Name:    "DB-IP Country Lite",
			Version: countryVer,
			Date:    countryDate,
			License: "CC BY 4.0",
			URL:     "https://db-ip.com/",
			Origin:  countryOrigin,
		},
		{
			Key:     "ip2region",
			Name:    "ip2region",
			Version: b.IP2RegionVer,
			Date:    b.IP2RegionDate,
			License: "Apache-2.0",
			URL:     "https://github.com/lionsoul2014/ip2region",
			Origin:  regionOrigin,
		},
		{
			Key:     "dbip_asn",
			Name:    "IP to ASN Lite by DB-IP",
			Version: b.ASNVer,
			Date:    b.ASNDate,
			License: "CC BY 4.0",
			URL:     "https://db-ip.com/",
			Origin:  asnOrigin,
		},
	}
	ok = true
	return ds, hashes, nil
}

func (s *Service) fetchDefaultUpstream(ctx context.Context) (*downloadedBundle, error) {
	ip2rSHA, ip2rDate, err := s.fetchGitHubLatestCommit(ctx, ip2regionCommitsAPI)
	if err != nil {
		return nil, fmt.Errorf("ip2region commit: %w", err)
	}
	dbipSHA, dbipDate, err := s.fetchGitHubLatestCommit(ctx, dbipCommitsAPI)
	if err != nil {
		return nil, fmt.Errorf("dbip-asn commit: %w", err)
	}

	files := make(map[string][]byte, 6)
	for _, name := range []string{"ip2region_v4.xdb", "ip2region_v6.xdb"} {
		b, err := s.httpGetBounded(ctx, ip2regionRawBase+ip2rSHA+"/data/"+name, maxDatasetBytes)
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", name, err)
		}
		files[name] = b
	}
	for _, name := range []string{"dbip-country-ipv4.csv", "dbip-country-ipv6.csv"} {
		b, err := s.httpGetBounded(ctx, dbipRawBase+dbipSHA+"/dbip-country/"+name, maxDatasetBytes)
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", name, err)
		}
		files[name] = b
	}
	for _, name := range []string{"dbip-asn-ipv4.csv", "dbip-asn-ipv6.csv"} {
		b, err := s.httpGetBounded(ctx, dbipRawBase+dbipSHA+"/dbip-asn/"+name, maxDatasetBytes)
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", name, err)
		}
		files[name] = b
	}

	verDate := ip2rDate.UTC().Format("2006-01-02")
	dbipVer := dbipDate.UTC().Format("2006-01")
	dbipDateStr := dbipDate.UTC().Format("2006-01-02")
	return &downloadedBundle{
		Version:       verDate + "-" + ip2rSHA[:7],
		IP2RegionVer:  verDate,
		IP2RegionDate: verDate,
		CountryVer:    dbipVer,
		CountryDate:   dbipDateStr,
		ASNVer:        dbipVer,
		ASNDate:       dbipDateStr,
		Files:         files,
	}, nil
}

func (s *Service) fetchGitHubLatestCommit(ctx context.Context, apiURL string) (string, time.Time, error) {
	b, err := s.httpGetBounded(ctx, apiURL, 128<<10)
	if err != nil {
		return "", time.Time{}, err
	}
	var commits []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(b, &commits); err != nil || len(commits) == 0 || !sha40Regex.MatchString(commits[0].SHA) {
		return "", time.Time{}, errors.New("invalid github commit response")
	}
	return commits[0].SHA, commits[0].Commit.Committer.Date, nil
}

func (s *Service) httpGetBounded(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ZProxy-Master")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	limited := &io.LimitedReader{R: resp.Body, N: limit + 1}
	b, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("response exceeds size limit")
	}
	return b, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
