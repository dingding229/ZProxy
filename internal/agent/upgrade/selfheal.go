package upgrade

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"zproxy/internal/release"
)

const defaultCanonicalBinPath = "/usr/local/bin/zproxy-agent"

var defaultSystemdUnitPaths = []string{
	"/etc/systemd/system/zproxy-agent.service",
	"/lib/systemd/system/zproxy-agent.service",
	"/usr/lib/systemd/system/zproxy-agent.service",
}

const defaultOpenRCScriptPath = "/etc/init.d/zproxy-agent"

// 以下钩子仅用于单元测试注入，生产保持默认实现。
var (
	readSelfExeFn        = defaultReadSelfExe
	selfExeContentPathFn = defaultSelfExeContentPath
	hasServiceManagerFn  = defaultHasServiceManager
)

func defaultReadSelfExe() (string, error) {
	if runtime.GOOS == "linux" {
		if p, err := os.Readlink("/proc/self/exe"); err == nil && p != "" {
			return p, nil
		}
	}
	return os.Executable()
}

func defaultSelfExeContentPath() string {
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/proc/self/exe"); err == nil {
			return "/proc/self/exe"
		}
	}
	if p, err := defaultReadSelfExe(); err == nil {
		return stripDeletedSuffix(p)
	}
	return ""
}

var (
	systemdRunDir = "/run/systemd/system"
	proc1CommPath = "/proc/1/comm"
)

func defaultHasServiceManager() bool {
	if os.Getenv("NOTIFY_SOCKET") != "" || os.Getenv("ZPROXY_OPENRC") == "1" {
		return true
	}
	if st, err := os.Stat(systemdRunDir); err == nil && st.IsDir() {
		// 容器可能只读挂载宿主 /run/systemd/system，需进一步确认 PID 1 为 systemd（R-10）。
		if raw, rerr := os.ReadFile(proc1CommPath); rerr == nil && strings.TrimSpace(string(raw)) == "systemd" {
			return true
		}
	}
	return false
}

func stripDeletedSuffix(p string) string {
	return strings.TrimSuffix(p, " (deleted)")
}

// isUpgradeTempPath 判断路径是否位于 <data_dir>/upgrade/ 下或为升级临时文件（.new / (deleted)）。
func isUpgradeTempPath(p, dataDir string) bool {
	if p == "" {
		return false
	}
	if strings.HasSuffix(p, " (deleted)") {
		return true
	}
	clean := filepath.Clean(p)
	if strings.HasSuffix(clean, ".new") {
		return true
	}
	if dataDir != "" {
		upDir := filepath.Clean(filepath.Join(dataDir, "upgrade"))
		if clean == upDir || strings.HasPrefix(clean, upDir+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// DiscoverCanonicalBinPath 按 systemd unit ExecStart -> OpenRC command -> 默认路径 发现正式二进制路径。
func DiscoverCanonicalBinPath(systemdUnitPaths []string, openrcScriptPath, defaultBin string) string {
	if len(systemdUnitPaths) == 0 {
		systemdUnitPaths = defaultSystemdUnitPaths
	}
	if openrcScriptPath == "" {
		openrcScriptPath = defaultOpenRCScriptPath
	}
	if defaultBin == "" {
		defaultBin = defaultCanonicalBinPath
	}
	for _, unit := range systemdUnitPaths {
		if p := parseSystemdExecStart(unit); p != "" {
			return p
		}
	}
	if p := parseOpenRCCommand(openrcScriptPath); p != "" {
		return p
	}
	return defaultBin
}

func parseSystemdExecStart(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
		if val == "" {
			continue
		}
		// 跳过 systemd ExecStart 前缀修饰符（-、@、+、!、!!）
		val = strings.TrimLeft(val, "-@+!")
		fields := strings.Fields(val)
		if len(fields) == 0 {
			continue
		}
		bin := strings.Trim(fields[0], `"'`)
		if filepath.IsAbs(bin) {
			return filepath.Clean(bin)
		}
	}
	return ""
}

func parseOpenRCCommand(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "command=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "command="))
		val = strings.Trim(val, `"'`)
		if filepath.IsAbs(val) {
			return filepath.Clean(val)
		}
	}
	return ""
}

// ResolveBinPath 解析升级应替换的正式二进制路径：
// 1. 显式传入的 explicit 非空且非临时路径时直接使用；
// 2. 父进程通过 ZPROXY_UPGRADE_BIN_PATH 传入的正式路径；
// 3. 实时 readlink /proc/self/exe（不依赖 os.Executable 启动缓存），若非 <data_dir>/upgrade/ 临时路径则使用；
// 4. 从 systemd unit / OpenRC / 默认路径发现且磁盘存在时使用。
func ResolveBinPath(explicit, dataDir string) string {
	if explicit != "" && !isUpgradeTempPath(explicit, dataDir) {
		return filepath.Clean(explicit)
	}
	if envBin := strings.TrimSpace(os.Getenv(EnvUpgradeBinPath)); envBin != "" && !isUpgradeTempPath(envBin, dataDir) {
		return filepath.Clean(envBin)
	}
	var rawExe string
	if exe, err := readSelfExeFn(); err == nil && exe != "" {
		rawExe = exe
		if !isUpgradeTempPath(exe, dataDir) {
			if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil && !isUpgradeTempPath(resolved, dataDir) {
				return filepath.Clean(resolved)
			}
			return filepath.Clean(exe)
		}
	}
	if cand := DiscoverCanonicalBinPath(nil, "", ""); cand != "" {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if explicit != "" {
		return filepath.Clean(explicit)
	}
	return stripDeletedSuffix(rawExe)
}

// SelfHealOptions 控制升级确认后的磁盘二进制自愈行为。
type SelfHealOptions struct {
	DataDir          string
	CurrentVersion   string
	Log              *slog.Logger
	Upgrader         *Upgrader // 可选：与在线升级 Switchover 共享互斥锁（R-07）
	SystemdUnitPaths []string
	OpenRCScriptPath string
	DefaultBinPath   string
	// ProbeVersion 可选覆盖目标二进制版本探测（测试注入用）；为空时执行 `<target> -version`。
	ProbeVersion func(ctx context.Context, binPath string) (string, error)
}

// SelfHealBinary 在升级已确认稳定后执行自愈：
// 若当前进程实际从 <data_dir>/upgrade/ 下运行（例如由旧版父进程触发切换后残留的磁盘旧二进制），
// 且宿主机存在 systemd/OpenRC（容器无服务管理器时不执行），而正式路径上的二进制存在、哈希与自身不同、
// 且版本探测成功且不比自身更新，则先备份 .prev 再原子替换为当前运行二进制，并同步修正 state.json。
// 任何失败仅记日志不影响服务运行。
func SelfHealBinary(ctx context.Context, opts SelfHealOptions) (bool, error) {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	if !hasServiceManagerFn() {
		return false, nil
	}
	if opts.Upgrader != nil {
		unlock, ok := opts.Upgrader.TryLockForSelfHeal()
		if !ok {
			log.Info("self-heal: upgrade switchover in progress, skipping")
			return false, nil
		}
		defer unlock()
	}
	// 仅在无状态文件或已确认（confirmed）时执行自愈，绝不在未确认/已回滚状态下覆盖磁盘二进制（R-07）。
	if st, ok, err := LoadState(opts.DataDir); err == nil && ok && st.Phase != PhaseConfirmed {
		return false, nil
	}

	rawExe, err := readSelfExeFn()
	if err != nil || rawExe == "" {
		return false, err
	}
	if !isUpgradeTempPath(rawExe, opts.DataDir) {
		return false, nil
	}

	target := DiscoverCanonicalBinPath(opts.SystemdUnitPaths, opts.OpenRCScriptPath, opts.DefaultBinPath)
	if target == "" || isUpgradeTempPath(target, opts.DataDir) {
		return false, nil
	}
	if _, err := os.Stat(target); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		log.Warn("self-heal: stat canonical binary failed", "target", target, "err", err)
		return false, err
	}
	// 若正式路径为符号链接，解析到真实目标文件再替换，避免用普通文件覆写符号链接（R-08）。
	if resolved, rerr := filepath.EvalSymlinks(target); rerr == nil && resolved != "" {
		resolved = filepath.Clean(resolved)
		if isUpgradeTempPath(resolved, opts.DataDir) {
			return false, nil
		}
		target = resolved
	}

	srcPath := selfExeContentPathFn()
	if srcPath == "" {
		srcPath = stripDeletedSuffix(rawExe)
	}
	selfHash, err := fileSHA256(srcPath)
	if err != nil {
		log.Warn("self-heal: hash running binary failed", "src", srcPath, "err", err)
		return false, err
	}
	targetHash, err := fileSHA256(target)
	if err != nil {
		log.Warn("self-heal: hash canonical binary failed", "target", target, "err", err)
		return false, err
	}
	if selfHash == targetHash {
		return false, nil
	}

	probeFn := opts.ProbeVersion
	if probeFn == nil {
		probeFn = probeBinaryVersion
	}
	targetVer, perr := probeFn(ctx, target)
	if perr != nil || targetVer == "" {
		log.Warn("self-heal: probe canonical binary version failed, skipping overwrite",
			"target", target, "err", perr)
		return false, nil
	}
	if opts.CurrentVersion != "" && release.IsNewer(targetVer, opts.CurrentVersion) {
		log.Warn("self-heal: canonical binary on disk is newer than running version, skipping overwrite",
			"target", target, "disk_version", targetVer, "running_version", opts.CurrentVersion)
		return false, nil
	}

	prevPath := target + ".prev"
	_, prevExistedErr := os.Stat(prevPath)
	prevExisted := prevExistedErr == nil
	if err := atomicReplaceFile(target, prevPath, false); err != nil {
		log.Warn("self-heal: backup canonical binary to .prev failed", "target", target, "prev", prevPath, "err", err)
		return false, err
	}
	if replaced, err := atomicReplaceFileEx(srcPath, target, false); err != nil {
		if replaced {
			// 正式文件已替换但后处理失败，尝试从 .prev 恢复
			_, _ = atomicReplaceFileEx(prevPath, target, false)
		}
		if !prevExisted {
			_ = removeFn(prevPath)
			_ = syncDirFn(filepath.Dir(prevPath))
		}
		log.Warn("self-heal: atomic replace canonical binary failed", "src", srcPath, "target", target, "err", err)
		return false, err
	}

	if st, ok, lerr := LoadState(opts.DataDir); lerr == nil && ok {
		if st.BinPath != target || st.PrevBinPath != prevPath {
			st.BinPath = target
			st.PrevBinPath = prevPath
			if serr := saveState(opts.DataDir, st); serr != nil {
				log.Warn("self-heal: update upgrade state paths failed", "err", serr)
			}
		}
	}

	log.Warn("self-healed stale agent binary on disk after upgrade confirmation",
		"running_exe", rawExe,
		"target", target,
		"prev", prevPath,
		"disk_version", targetVer,
		"running_version", opts.CurrentVersion)
	return true, nil
}

func fileSHA256(path string) (string, error) {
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

// normalizeVersionToken 统一去除形如 v1.2.3 / V1.2.3 的前导 v 前缀，用于精确版本比对（B-03）。
func normalizeVersionToken(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}

// ParseVersionOutput 从 `<binary> -version` 输出中解析固定格式的版本号字段（L07 / B-03）。
// buildinfo.String() 形如 "0.0.16 (abc123, 2026-...)"；兼容 "zproxy-agent 0.0.16 ..."，并统一去除前导 v 前缀。
func ParseVersionOutput(out string) (string, error) {
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		v := fields[0]
		if strings.EqualFold(v, "zproxy-agent") && len(fields) > 1 {
			v = fields[1]
		}
		v = normalizeVersionToken(v)
		if v == "" {
			return "", errors.New("empty version token")
		}
		return v, nil
	}
	return "", errors.New("empty version output")
}

func probeBinaryVersion(ctx context.Context, binPath string) (string, error) {
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, binPath, "-version").CombinedOutput()
	if err != nil {
		return "", err
	}
	return ParseVersionOutput(string(out))
}

func (u *Upgrader) resolveBinPathForSwitchover() string {
	if u.cfg.BinPath != "" && !isUpgradeTempPath(u.cfg.BinPath, u.cfg.DataDir) {
		return filepath.Clean(u.cfg.BinPath)
	}
	return ResolveBinPath("", u.cfg.DataDir)
}

func (u *Upgrader) BinPath() string {
	return u.resolveBinPathForSwitchover()
}

func fmtUpgradeEnv(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	if val != "" {
		out = append(out, prefix+val)
	}
	return out
}

// ValidateSelfHealSyncError 用于外部检查非致命错误类型（无导出需求时占位）。
var _ = fmt.Sprintf
