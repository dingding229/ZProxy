package upgrade

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
