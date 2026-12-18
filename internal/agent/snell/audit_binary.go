package snell

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	defaultAuditBinDir  = "/usr/local/lib/zproxy-agent/snell-audit"
	defaultAuditWorkDir = "/var/lib/zproxy-agent-audit"
)

// checkRootOwnerFn 校验目录属主是否为 uid 0（root）；单元测试可注入覆盖以模拟非 root 属主场景。
var checkRootOwnerFn = defaultCheckRootOwner

func defaultCheckRootOwner(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot determine directory owner")
	}
	if st.Uid != 0 {
		return fmt.Errorf("owner uid %d is not root (0)", st.Uid)
	}
	return nil
}

// DeriveAuditBinDir 根据 SnellExtractDir 推导同级的 snell-audit 目录。
// 例如 /usr/local/lib/zproxy-agent/snell -> /usr/local/lib/zproxy-agent/snell-audit。
func DeriveAuditBinDir(extractDir string) string {
	if extractDir == "" {
		return defaultAuditBinDir
	}
	clean := filepath.Clean(extractDir)
	parent := filepath.Dir(clean)
	if parent == "" || parent == "." || parent == "/" {
		return defaultAuditBinDir
	}
	return filepath.Join(parent, "snell-audit")
}

// DeriveAuditWorkDir 根据 Agent dataDir 推导审计模式下 snell-server 的配置/工作根目录。
// 安装脚本通常将 dataDir（如 /var/lib/zproxy-agent）设为 0700，审计 UID 无法穿越；
// 因此使用同级自管目录 <parent>/<base>-audit（如 /var/lib/zproxy-agent-audit，模式 0711，不改 dataDir 权限）。
// 不回退到全局可写的 /tmp，若该目录不可穿越或校验失败则由上层降级为非审计模式并上报 warning。
func DeriveAuditWorkDir(dataDir string) string {
	if dataDir == "" {
		return defaultAuditWorkDir
	}
	clean := filepath.Clean(dataDir)
	parent := filepath.Dir(clean)
	base := filepath.Base(clean)
	if parent == "" || parent == "." || parent == "/" || base == "" || base == "." {
		return defaultAuditWorkDir
	}
	return filepath.Join(parent, base+"-audit")
}

// ensureSafeRootDir 用 Lstat 校验审计自管根目录安全性：
// 1. 不存在时在祖先可穿越的前提下由 Agent 以 perm（0711/0755）创建；
// 2. 必须不是符号链接、必须是目录、属主为 uid 0、不可被 group/other 写（mode&0o022==0）；
// 3. 所有祖先目录对 other 具备穿越（+x）权限。
func ensureSafeRootDir(dir string, perm os.FileMode) error {
	if dir == "" {
		return errors.New("audit root dir is empty")
	}
	clean := filepath.Clean(dir)
	if err := auditAncestorError(clean); err != nil {
		return err
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("lstat %s: %w", clean, err)
		}
		if mkErr := os.MkdirAll(filepath.Dir(clean), perm); mkErr != nil {
			return fmt.Errorf("mkdir parent of %s: %w", clean, mkErr)
		}
		// Only chmod a leaf we actually created, never an existing directory.
		if mkErr := os.Mkdir(clean, perm); mkErr != nil {
			return fmt.Errorf("mkdir %s: %w", clean, mkErr)
		}
		if chErr := os.Chmod(clean, perm); chErr != nil {
			return fmt.Errorf("chmod %s: %w", clean, chErr)
		}
		if err := auditAncestorError(clean); err != nil {
			return err
		}
		fi, err = os.Lstat(clean)
		if err != nil {
			return fmt.Errorf("lstat %s after create: %w", clean, err)
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", clean)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", clean)
	}
	if err := checkRootOwnerFn(fi); err != nil {
		return fmt.Errorf("%s ownership check failed: %w", clean, err)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has unsafe writable mode %04o (group/other writable)", clean, fi.Mode().Perm())
	}
	if fi.Mode().Perm()&0o001 == 0 {
		return fmt.Errorf("%s is not traversable by audit UID (mode %04o)", clean, fi.Mode().Perm())
	}
	return nil
}

// CheckSafeRootDirReadOnly 对审计自管根目录执行与 ensureSafeRootDir 相同的只读安全检查，不创建或修改目录。
func CheckSafeRootDirReadOnly(dir string) error {
	if dir == "" {
		return errors.New("audit root dir is empty")
	}
	clean := filepath.Clean(dir)
	if err := auditAncestorError(clean); err != nil {
		return err
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("lstat %s: %w", clean, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", clean)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", clean)
	}
	if err := checkRootOwnerFn(fi); err != nil {
		return fmt.Errorf("%s ownership check failed: %w", clean, err)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has unsafe writable mode %04o (group/other writable)", clean, fi.Mode().Perm())
	}
	if fi.Mode().Perm()&0o001 == 0 {
		return fmt.Errorf("%s is not traversable by audit UID (mode %04o)", clean, fi.Mode().Perm())
	}
	return nil
}

// CanAuditUIDExec 导出只读权限检查，供自检模块复用。
func CanAuditUIDExec(binPath string) bool {
	return canAuditUIDExec(binPath)
}

// canAuditUIDExec 检查 binPath 能否被非 root 的审计 UID（如 3000000001）执行：
// 1. 解析符号链接后的路径上，每一级祖先目录对 other 具备穿越权限（0o001）；
// 2. 目标文件本身是常规文件，且对 other 具备读+执行权限（0o005）。
// 注意：不能在 root 进程下用 access(2)/faccessat(2) 检查，因为 root 会绕过权限位。
func canAuditUIDExec(binPath string) bool {
	if binPath == "" {
		return false
	}
	resolved, err := filepath.EvalSymlinks(binPath)
	if err != nil {
		return false
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return false
	}
	fi, err := os.Stat(resolved)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if fi.Mode().Perm()&0o005 != 0o005 {
		return false
	}
	// 检查每一级祖先目录对 other 具备 +x（穿越）权限
	cur := filepath.Dir(resolved)
	for {
		dfi, derr := os.Stat(cur)
		if derr != nil || !dfi.IsDir() {
			return false
		}
		if dfi.Mode().Perm()&0o001 == 0 {
			return false
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return true
}

func auditBinaryName(version int) string {
	switch version {
	case 4, 5:
		return "snell-v5"
	default:
		return "snell-v6"
	}
}

// prepareAuditBinary 确保审计 UID 可执行 snell-server 二进制：
//   - 若原路径已满足审计 UID 可执行条件，直接返回原路径（copied=false）；
//   - 否则校验 auditBinRoot 安全性（Lstat 非符号链接、root 属主、不可被 group/other 写、祖先可穿越），
//     并将二进制原子复制到 <auditBinRoot>/<sha256>/snell-v{5,6}（0755、属主 root，O_EXCL 临时文件 + rename）；
//     绝不修改用户原路径及其父目录的权限，也绝不回退到全局可写的 /tmp。
func prepareAuditBinary(srcPath string, version int, auditBinRoot string) (string, bool, error) {
	if canAuditUIDExec(srcPath) {
		return srcPath, false, nil
	}
	if auditBinRoot == "" {
		auditBinRoot = defaultAuditBinDir
	}
	if err := ensureSafeRootDir(auditBinRoot, 0o755); err != nil {
		return "", false, err
	}
	sumHex, err := sha256FileHex(srcPath)
	if err != nil {
		return "", false, fmt.Errorf("hash %s: %w", srcPath, err)
	}
	binName := auditBinaryName(version)
	targetDir := filepath.Join(auditBinRoot, sumHex)
	dstPath := filepath.Join(targetDir, binName)

	if err := ensureSafeRootDir(targetDir, 0o755); err != nil {
		return "", false, err
	}

	// 若目标文件已存在、非符号链接、校验和一致且审计 UID 可执行，直接复用
	if lfi, lerr := os.Lstat(dstPath); lerr == nil && lfi.Mode()&os.ModeSymlink == 0 && lfi.Mode().IsRegular() && lfi.Mode().Perm()&0o022 == 0 && checkRootOwnerFn(lfi) == nil {
		if existingHex, herr := sha256FileHex(dstPath); herr == nil && existingHex == sumHex && canAuditUIDExec(dstPath) {
			cleanupStaleAuditBinaries(auditBinRoot, sumHex, binName)
			return dstPath, true, nil
		}
	}

	if err := atomicCopyExecutable(srcPath, dstPath, sumHex); err != nil {
		return "", false, err
	}
	if !canAuditUIDExec(dstPath) {
		return "", false, fmt.Errorf("copied audit binary %s is still not executable by audit UID", dstPath)
	}
	cleanupStaleAuditBinaries(auditBinRoot, sumHex, binName)
	return dstPath, true, nil
}

// ancestorsTraversable 检查 dir 的所有已存在祖先目录是否对 other 具备穿越（+x）权限。
func ancestorsTraversable(dir string) bool { return auditAncestorError(dir) == nil }

func auditAncestorError(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for cur := filepath.Dir(abs); ; cur = filepath.Dir(cur) {
		fi, e := os.Lstat(cur)
		if e == nil {
			if !fi.IsDir() || fi.Mode().Perm()&1 == 0 {
				return fmt.Errorf("audit ancestor %s is not traversable by audit UID (mode %s)", cur, fi.Mode())
			}
		} else if !os.IsNotExist(e) {
			return fmt.Errorf("check audit ancestor %s: %w", cur, e)
		}
		if filepath.Dir(cur) == cur {
			return nil
		}
	}
}

// Fixed order across restarts. Only use system alternatives for the standard
// installation; never silently redirect a custom deployment into another instance.
func auditWorkRoots(preferred string) []string {
	if preferred == defaultAuditWorkDir {
		return []string{preferred, "/opt/zproxy-agent-audit", "/usr/lib/zproxy-agent-audit"}
	}
	return []string{preferred}
}

func selectAuditWorkRoot(preferred string) string {
	for _, root := range auditWorkRoots(preferred) {
		if err := ensureSafeRootDir(root, 0o711); err == nil {
			return root
		}
	}
	return preferred // resolveAuditExecBin reports the actual safety error
}

// The already verified work root is independent of the binary extraction tree.
// Never chmod an existing system directory to make an audit UID pass through it.
func prepareAuditBinaryWithFallback(src string, version int, primary, work string) (string, bool, error) {
	dst, copied, err := prepareAuditBinary(src, version, primary)
	if err == nil {
		// If the preferred tree becomes usable again, retire only managed copies.
		alt := filepath.Join(work, ".exec")
		if primary != alt && CheckSafeRootDirReadOnly(alt) == nil && !strings.HasPrefix(dst, alt+string(os.PathSeparator)) {
			cleanupStaleAuditBinaries(alt, "", auditBinaryName(version))
		}
		return dst, copied, nil
	}
	if auditAncestorError(primary) == nil {
		return dst, copied, err
	}
	if e := CheckSafeRootDirReadOnly(work); e != nil {
		return "", false, errors.Join(err, e)
	}
	dst, copied, e := prepareAuditBinary(src, version, filepath.Join(work, ".exec"))
	if e != nil {
		return "", false, errors.Join(err, e)
	}
	return dst, copied, nil
}

func sha256FileHex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func atomicCopyExecutable(srcPath, dstPath, wantHex string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer in.Close()

	dir := filepath.Dir(dstPath)
	// os.CreateTemp 使用 O_RDWR|O_CREATE|O_EXCL，不跟随符号链接
	tmp, err := os.CreateTemp(dir, ".snell-audit-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), in); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy %s -> %s: %w", srcPath, tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantHex {
		return fmt.Errorf("sha256 mismatch after copy: got %s want %s", got, wantHex)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if os.Geteuid() == 0 {
		_ = os.Chown(tmpName, 0, 0)
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpName, dstPath, err)
	}
	cleanupTmp = false
	return nil
}

func cleanupStaleAuditBinaries(root, keepSha, binName string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if !ent.IsDir() || ent.Name() == keepSha {
			continue
		}
		if hash, e := hex.DecodeString(ent.Name()); e != nil || len(hash) != sha256.Size {
			continue
		}
		dir := filepath.Join(root, ent.Name())
		if CheckSafeRootDirReadOnly(dir) != nil {
			continue
		}
		_ = os.Remove(filepath.Join(dir, binName))
		if rem, rerr := os.ReadDir(dir); rerr == nil && len(rem) == 0 {
			_ = os.Remove(dir)
		}
	}
}

func isAuditStartPermErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, os.ErrPermission)
}

// AuditRuntimeRoot keeps OpenWrt's loader and libraries reachable as well as
// the copied server. Never reuse a writable or symlinked runtime root.
func AuditRuntimeRoot(dataDir string) (string, error) {
	root := selectAuditWorkRoot(DeriveAuditWorkDir(dataDir))
	if err := CheckSafeRootDirReadOnly(root); err != nil {
		return "", err
	}
	dir := filepath.Join(root, ".glibc")
	if err := ensureSafeRootDir(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}
