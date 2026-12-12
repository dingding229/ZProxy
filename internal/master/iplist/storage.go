package iplist

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"zproxy/internal/runtimeutil"
)

// FileStore 管理 <data_dir>/ip-lists/<sha256>.txt 内容寻址文件与编译缓存。
type FileStore struct {
	dir string

	mu    sync.RWMutex
	cache map[string]*CompiledList
}

// NewFileStore 创建名单文件存储（目录在首次写入时自动创建）。
func NewFileStore(dataDir string) *FileStore {
	return &FileStore{
		dir:   filepath.Join(dataDir, "ip-lists"),
		cache: make(map[string]*CompiledList),
	}
}

// Dir 返回底层存储目录路径。
func (fs *FileStore) Dir() string {
	if fs == nil {
		return ""
	}
	return fs.dir
}

// IsValidSHA256 校验 64 位小写 hex 字符串。
func IsValidSHA256(sha string) bool {
	if len(sha) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := sha[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (fs *FileStore) filePath(sha string) (string, error) {
	if fs == nil || fs.dir == "" {
		return "", errors.New("iplist: file store not initialized")
	}
	if !IsValidSHA256(sha) {
		return "", errors.New("iplist: invalid sha256")
	}
	return filepath.Join(fs.dir, sha+".txt"), nil
}

var ErrCorruptedFile = errors.New("iplist: file content sha256 mismatch")

// Write 原子写入 <sha256>.txt 并校验内容哈希。
// 若已有文件但内容哈希不符（损坏），会强制覆盖并清理编译缓存。
// 返回 written=true 表示实际写入/修复了文件，written=false 表示文件已存在且校验通过。
func (fs *FileStore) Write(sha string, body []byte) (bool, error) {
	path, err := fs.filePath(sha)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != sha {
		return false, errors.New("iplist: content sha256 mismatch")
	}
	if err := os.MkdirAll(fs.dir, 0o755); err != nil {
		return false, fmt.Errorf("iplist: mkdir %s: %w", fs.dir, err)
	}
	if existing, rerr := os.ReadFile(path); rerr == nil {
		esum := sha256.Sum256(existing)
		if hex.EncodeToString(esum[:]) == sha {
			return false, nil
		}
	}
	tmp, err := os.CreateTemp(fs.dir, ".tmp-*.txt")
	if err != nil {
		return false, fmt.Errorf("iplist: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("iplist: write temp file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("iplist: chmod temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("iplist: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("iplist: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return false, fmt.Errorf("iplist: rename temp file: %w", err)
	}
	ok = true
	fs.mu.Lock()
	delete(fs.cache, sha)
	if len(fs.cache) > 64 {
		clear(fs.cache)
	}
	fs.mu.Unlock()
	runtimeutil.ReleaseMemory()
	return true, nil
}

// Exists 检查指定 sha256 的名单正文文件是否存在。
func (fs *FileStore) Exists(sha string) bool {
	path, err := fs.filePath(sha)
	if err != nil {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// Read 读取指定 sha256 的名单正文。
func (fs *FileStore) Read(sha string) ([]byte, error) {
	path, err := fs.filePath(sha)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// ReadVerified 读取指定 sha256 的名单正文并校验内容哈希，不符返回 ErrCorruptedFile。
func (fs *FileStore) ReadVerified(sha string) ([]byte, error) {
	body, err := fs.Read(sha)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != sha {
		return nil, ErrCorruptedFile
	}
	return body, nil
}

// Remove 删除指定 sha256 的名单文件并淘汰编译缓存。
func (fs *FileStore) Remove(sha string) {
	path, err := fs.filePath(sha)
	if err == nil {
		_ = os.Remove(path)
	}
	fs.mu.Lock()
	delete(fs.cache, sha)
	fs.mu.Unlock()
}

// LoadCompiled 加载并缓存指定 sha256 的只读区间快照，供 lookup 与 preview 使用。
func (fs *FileStore) LoadCompiled(sha string) (*CompiledList, error) {
	if !IsValidSHA256(sha) {
		return nil, errors.New("iplist: invalid sha256")
	}
	fs.mu.RLock()
	cached, ok := fs.cache[sha]
	fs.mu.RUnlock()
	if ok {
		return cached, nil
	}
	body, err := fs.ReadVerified(sha)
	if err != nil {
		return nil, err
	}
	compiled := ParseCompiledList(body)
	fs.mu.Lock()
	if len(fs.cache) >= 64 {
		clear(fs.cache)
	}
	fs.cache[sha] = compiled
	fs.mu.Unlock()
	return compiled, nil
}

// GC 按活跃 sha256 集合清理磁盘上不再被引用的名单文件，并同步淘汰内存缓存。
func (fs *FileStore) GC(activeSHAs map[string]struct{}) int {
	if fs == nil || fs.dir == "" {
		return 0
	}
	entries, err := os.ReadDir(fs.dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".txt") || strings.HasPrefix(name, ".") {
			continue
		}
		sha := strings.TrimSuffix(name, ".txt")
		if !IsValidSHA256(sha) {
			continue
		}
		if _, keep := activeSHAs[sha]; keep {
			continue
		}
		if err := os.Remove(filepath.Join(fs.dir, name)); err == nil {
			removed++
		}
	}
	fs.mu.Lock()
	for sha := range fs.cache {
		if _, keep := activeSHAs[sha]; !keep {
			delete(fs.cache, sha)
		}
	}
	fs.mu.Unlock()
	return removed
}
