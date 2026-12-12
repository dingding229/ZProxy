package upgrade

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"zproxy/internal/release"
	"zproxy/internal/runtimeutil"
	"zproxy/internal/wire"
)

const (
	defaultReadyTimeout = 60 * time.Second
	defaultDrainTimeout = 10 * time.Minute
	maxManifestBytes    = 1 << 20   // 1 MiB
	maxBinaryBytes      = 256 << 20 // 256 MiB
)

// Hooks 将 Upgrader 与 Agent 的监听管理器解耦。
type Hooks struct {
	PrepareSwitchover func()
	RecoverSwitchover func(ctx context.Context)
	ExportListeners   func() ([]ExportedFD, error)
	StopAccepting     func()
	ActiveConns       func() int
	FlushTraffic      func()
	// OnDowngrade 在明确向更低版本回退/降级前调用，用于直接清理旧版不认识的 nftables 表。
	OnDowngrade func()
}

// Config 描述 Upgrader 的运行参数。
type Config struct {
	MasterURL      string
	Token          string
	DataDir        string
	BinPath        string   // 默认 os.Executable()
	Args           []string // 默认 os.Args[1:]
	CurrentVersion string
	DrainTimeout   time.Duration
	ReadyTimeout   time.Duration
	HTTPClient     *http.Client
	Log            *slog.Logger
	Hooks          Hooks
	// PublicKeysOverride 仅用于测试注入公钥；为空时使用编译期 release.TrustedKeys()。
	PublicKeysOverride string
}

type Upgrader struct {
	cfg  Config
	opMu sync.Mutex // 互斥保护 Switchover 与 SelfHealBinary，避免并发替换磁盘二进制（R-07）
}

// TryLockForSelfHeal 尝试获取自愈互斥锁；若当前正在执行 Switchover 则返回 (nil, false)。
func (u *Upgrader) TryLockForSelfHeal() (func(), bool) {
	if u == nil {
		return func() {}, true
	}
	if !u.opMu.TryLock() {
		return nil, false
	}
	return u.opMu.Unlock, true
}

func NewUpgrader(cfg Config) *Upgrader {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Minute}
	} else {
		cp := *cfg.HTTPClient
		cfg.HTTPClient = &cp
	}
	masterBase, _ := url.Parse(strings.TrimRight(cfg.MasterURL, "/"))
	origCheck := cfg.HTTPClient.CheckRedirect
	cfg.HTTPClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("upgrade: stopped after 10 redirects")
		}
		if masterBase != nil && masterBase.Scheme != "" && masterBase.Host != "" {
			if !strings.EqualFold(req.URL.Scheme, masterBase.Scheme) || !strings.EqualFold(req.URL.Host, masterBase.Host) {
				return fmt.Errorf("upgrade: cross-origin redirect to %s://%s rejected (must match %s://%s)",
					req.URL.Scheme, req.URL.Host, masterBase.Scheme, masterBase.Host)
			}
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = defaultDrainTimeout
	}
	if cfg.ReadyTimeout <= 0 {
		cfg.ReadyTimeout = defaultReadyTimeout
	}
	cfg.BinPath = ResolveBinPath(cfg.BinPath, cfg.DataDir)
	if cfg.Args == nil {
		cfg.Args = append([]string(nil), os.Args[1:]...)
	}
	return &Upgrader{cfg: cfg}
}

// DownloadAndVerify 下载发布清单与签名，校验 Ed25519 签名，下载本机架构二进制并校验 SHA-256 与大小，
// 返回新二进制路径（<data_dir>/upgrade/zproxy-agent.new，权限 0755）。
func (u *Upgrader) DownloadAndVerify(ctx context.Context, req wire.Upgrade) (string, error) {
	if req.URL == "" {
		return "", errors.New("upgrade: empty manifest url")
	}
	manifestURL, err := resolveSameOriginURL(u.cfg.MasterURL, req.URL)
	if err != nil {
		return "", fmt.Errorf("upgrade: resolve manifest url: %w", err)
	}

	manifestBytes, err := u.fetchBytes(ctx, manifestURL, maxManifestBytes)
	if err != nil {
		return "", fmt.Errorf("upgrade: fetch manifest: %w", err)
	}

	// 校验清单本身的 SHA-256（若主控下发了 sha256）
	if req.SHA256 != "" {
		sum := sha256.Sum256(manifestBytes)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, strings.TrimSpace(req.SHA256)) {
			return "", fmt.Errorf("upgrade: manifest sha256 mismatch: got %s want %s", got, req.SHA256)
		}
	}

	// 校验 Ed25519 签名
	keys, err := u.trustedKeys()
	if err != nil {
		return "", fmt.Errorf("upgrade: load trusted public keys: %w", err)
	}
	if len(keys) > 0 {
		sigURL := manifestURL + ".sig"
		sigBytes, err := u.fetchBytes(ctx, sigURL, 4096)
		if err != nil {
			return "", fmt.Errorf("upgrade: fetch manifest signature: %w", err)
		}
		if err := release.VerifyManifest(keys, manifestBytes, string(sigBytes)); err != nil {
			return "", fmt.Errorf("upgrade: verify manifest signature: %w", err)
		}
	} else if release.AllowUnsignedDevBuild(u.cfg.CurrentVersion) {
		u.cfg.Log.Warn("未启用签名校验（开发构建未注入发布公钥），仅校验同源主控与 SHA-256",
			"version", req.Version, "manifest_url", manifestURL)
	} else {
		return "", errors.New("upgrade: release public keys not configured (fail-closed for non-dev build)")
	}

	manifest, err := release.ParseManifest(manifestBytes)
	if err != nil {
		return "", fmt.Errorf("upgrade: parse manifest: %w", err)
	}
	if req.Version != "" && manifest.Version != req.Version {
		return "", fmt.Errorf("upgrade: manifest version %q != requested %q", manifest.Version, req.Version)
	}

	platform := runtime.GOOS + "-" + runtime.GOARCH
	mf, ok := manifest.Files[platform]
	if !ok {
		return "", fmt.Errorf("upgrade: platform %s not found in manifest %s", platform, manifest.Version)
	}

	binURL, err := resolveSameOriginRelURL(u.cfg.MasterURL, manifestURL, mf.URL)
	if err != nil {
		return "", fmt.Errorf("upgrade: resolve binary url: %w", err)
	}

	upgradeDir := filepath.Join(u.cfg.DataDir, "upgrade")
	if err := os.MkdirAll(upgradeDir, 0o700); err != nil {
		return "", fmt.Errorf("upgrade: mkdir %s: %w", upgradeDir, err)
	}

	newBinPath := filepath.Join(upgradeDir, "zproxy-agent.new")
	tmpPath := newBinPath + ".tmp"
	if err := u.downloadAndHashFile(ctx, binURL, tmpPath, mf.SHA256, mf.Size); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("upgrade: chmod new binary: %w", err)
	}
	if err := os.Rename(tmpPath, newBinPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("upgrade: stage new binary: %w", err)
	}
	return newBinPath, nil
}

// SelfTest 执行新二进制的 -version，确认可运行且解析出的版本号精确匹配（L07）。
func (u *Upgrader) SelfTest(ctx context.Context, newBinPath, expectedVersion string) error {
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, newBinPath, "-version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("upgrade: self-test failed: %w (output: %s)", err, strings.TrimSpace(string(out)))
	}
	outStr := strings.TrimSpace(string(out))
	gotVersion, err := ParseVersionOutput(outStr)
	if err != nil {
		return fmt.Errorf("upgrade: self-test parse version failed: %w (output: %q)", err, outStr)
	}
	want := normalizeVersionToken(expectedVersion)
	if want != "" && gotVersion != want {
		return fmt.Errorf("upgrade: self-test version mismatch: got %q want %q (output: %q)", gotVersion, want, outStr)
	}
	return nil
}

// Switchover 启动新进程并传递监听 FD，等待其就绪（最多 ReadyTimeout）。
// 在 OpenRC（ZPROXY_OPENRC=1）环境下因缺少 sd_notify MAINPID 交接能力，
// 退化为「原子替换二进制 + 写 unconfirmed 状态 + 排空退出，由 supervise-daemon 拉起新版本」。
// 若失败或超时：杀掉新进程并返回错误，旧进程原样继续服务。
func (u *Upgrader) Switchover(ctx context.Context, newBinPath, targetVersion string, onSwitched func()) error {
	return u.SwitchoverWithID(ctx, newBinPath, targetVersion, 0, onSwitched)
}

// SwitchoverWithID 执行平滑升级切换并绑定升级任务 ID（M19 / H10）。
func (u *Upgrader) SwitchoverWithID(ctx context.Context, newBinPath, targetVersion string, upgradeID int64, onSwitched func()) error {
	u.opMu.Lock()
	defer u.opMu.Unlock()
	if os.Getenv("ZPROXY_OPENRC") == "1" {
		return u.switchoverOpenRC(ctx, newBinPath, targetVersion, upgradeID, onSwitched)
	}
	if targetVersion != "" && release.IsNewer(u.cfg.CurrentVersion, targetVersion) && u.cfg.Hooks.OnDowngrade != nil {
		u.cfg.Log.Info("downgrade detected before switchover; cleaning up nftables tables before detach",
			"current_version", u.cfg.CurrentVersion, "target_version", targetVersion)
		u.cfg.Hooks.OnDowngrade()
	}
	if u.cfg.Hooks.PrepareSwitchover != nil {
		u.cfg.Hooks.PrepareSwitchover()
	}
	recoverOnEarlyErr := func() {
		if u.cfg.Hooks.RecoverSwitchover != nil {
			u.cfg.Hooks.RecoverSwitchover(ctx)
		}
	}
	var exported []ExportedFD
	if u.cfg.Hooks.ExportListeners != nil {
		var err error
		exported, err = u.cfg.Hooks.ExportListeners()
		if err != nil {
			u.cfg.Log.Warn("export listeners failed, falling back to rebind", "err", err)
		}
	}
	closeExported := func() {
		for _, e := range exported {
			if e.File != nil {
				_ = e.File.Close()
			}
		}
	}

	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		closeExported()
		recoverOnEarlyErr()
		return fmt.Errorf("upgrade: create ready pipe: %w", err)
	}
	defer pipeR.Close()

	extraFiles := make([]*os.File, 0, len(exported)+1)
	entries := make([]FDEntry, 0, len(exported))
	for i, exp := range exported {
		childFD := 3 + i
		entry := exp.Entry
		entry.FD = childFD
		entries = append(entries, entry)
		extraFiles = append(extraFiles, exp.File)
	}
	pipeChildFD := 3 + len(exported)
	extraFiles = append(extraFiles, pipeW)

	encodedFDs, err := EncodeFDs(entries)
	if err != nil {
		_ = pipeW.Close()
		closeExported()
		recoverOnEarlyErr()
		return err
	}

	// 过滤掉旧的升级环境变量，避免污染子进程
	targetBinPath := u.resolveBinPathForSwitchover()
	env := make([]string, 0, len(os.Environ())+5)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, EnvInheritedFDs+"=") ||
			strings.HasPrefix(kv, EnvUpgradePipeFD+"=") ||
			strings.HasPrefix(kv, EnvUpgradeChild+"=") ||
			strings.HasPrefix(kv, EnvUpgradeBinPath+"=") ||
			strings.HasPrefix(kv, EnvUpgradeID+"=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		EnvInheritedFDs+"="+encodedFDs,
		fmt.Sprintf("%s=%d", EnvUpgradePipeFD, pipeChildFD),
		EnvUpgradeChild+"=1",
	)
	if targetBinPath != "" {
		env = append(env, EnvUpgradeBinPath+"="+targetBinPath)
	}
	if upgradeID > 0 {
		env = append(env, fmt.Sprintf("%s=%d", EnvUpgradeID, upgradeID))
	}

	cmd := exec.Command(newBinPath, u.cfg.Args...)
	cmd.Env = env
	cmd.ExtraFiles = extraFiles
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		_ = pipeW.Close()
		closeExported()
		recoverOnEarlyErr()
		return fmt.Errorf("upgrade: start new agent: %w", err)
	}
	// 子进程已继承这些 FD，父进程立即关闭副本
	_ = pipeW.Close()
	closeExported()

	u.cfg.Log.Info("spawned new agent process for switchover",
		"new_pid", cmd.Process.Pid,
		"target_version", targetVersion,
		"passed_fds", len(entries))

	readyCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(pipeR)
		if sc.Scan() && strings.TrimSpace(sc.Text()) == "READY" {
			readyCh <- nil
			return
		}
		if err := sc.Err(); err != nil {
			readyCh <- err
			return
		}
		readyCh <- errors.New("ready pipe closed before READY")
	}()

	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	timer := time.NewTimer(u.cfg.ReadyTimeout)
	defer timer.Stop()

	var waitErr error
	select {
	case err := <-readyCh:
		waitErr = err
	case err := <-exitCh:
		if err == nil {
			waitErr = errors.New("new agent exited prematurely with code 0")
		} else {
			waitErr = fmt.Errorf("new agent exited prematurely: %w", err)
		}
	case <-timer.C:
		waitErr = fmt.Errorf("new agent did not become ready within %s", u.cfg.ReadyTimeout)
	case <-ctx.Done():
		waitErr = ctx.Err()
	}

	abortChild := func(reason string, cause error) error {
		u.cfg.Log.Error(reason, "new_pid", cmd.Process.Pid, "err", cause)
		_ = cmd.Process.Kill()
		// 等待被杀子进程退出并释放端口后再恢复监听（最多等 3s）
		select {
		case <-exitCh:
		case <-time.After(3 * time.Second):
		}
		// 子进程可能已向 systemd 发送 MAINPID=<child>，夺回 MAINPID 防止 systemd 误判主进程退出
		_ = Notify(FormatMainPIDReady(os.Getpid()))
		if ctx.Err() == nil && u.cfg.Hooks.RecoverSwitchover != nil {
			u.cfg.Hooks.RecoverSwitchover(ctx)
		}
		return cause
	}

	if waitErr != nil {
		return abortChild("new agent switchover failed, killing child and keeping old version", waitErr)
	}

	// H10：新进程已就绪后，必须建立可靠回滚点并完成正式文件替换与 unconfirmed 状态落盘；
	// 任一步骤失败都必须中止升级并恢复旧进程，绝不得静默返回成功。
	binPath := targetBinPath
	if binPath == "" {
		return abortChild("aborting switchover: target binary path unavailable",
			errors.New("upgrade: target binary path is empty"))
	}
	// B-03：保存升级前可能已存在的 .prev，若后续正式文件替换失败则恢复到升级前的 .prev 状态（无则删除新生成的 .prev）。
	prevPath := binPath + ".prev"
	prevBackupPath := prevPath + ".pre-upgrade"
	hadPrev := false
	if st, err := os.Lstat(prevPath); err == nil && st.Mode().IsRegular() {
		if bErr := atomicReplaceFile(prevPath, prevBackupPath, false); bErr == nil {
			hadPrev = true
		}
	}
	restorePrev := func() {
		if hadPrev {
			_ = os.Rename(prevBackupPath, prevPath)
		} else {
			_ = os.Remove(prevPath)
		}
	}
	cleanupPrevBackup := func() {
		if hadPrev {
			_ = os.Remove(prevBackupPath)
		}
	}

	if err := atomicReplaceFile(binPath, prevPath, false); err != nil {
		cleanupPrevBackup()
		return abortChild("aborting switchover: backup current binary to .prev failed",
			fmt.Errorf("upgrade: backup current binary to %s: %w", prevPath, err))
	}
	if err := atomicReplaceFile(newBinPath, binPath, true); err != nil {
		restorePrev()
		return abortChild("aborting switchover: replace formal binary failed after child ready",
			fmt.Errorf("upgrade: install binary to %s: %w", binPath, err))
	}
	if err := MarkUnconfirmed(u.cfg.DataDir, State{
		UpgradeID:     upgradeID,
		TargetVersion: targetVersion,
		PrevVersion:   u.cfg.CurrentVersion,
		SwitchedAt:    time.Now().Unix(),
		BinPath:       binPath,
		PrevBinPath:   prevPath,
	}); err != nil {
		// 正式文件已被替换但事务状态写盘失败：立即从 .prev 恢复正式二进制，再恢复升级前的 .prev 状态。
		if restoreErr := atomicReplaceFile(prevPath, binPath, false); restoreErr != nil {
			u.cfg.Log.Error("restore formal binary from .prev after MarkUnconfirmed failure also failed",
				"bin", binPath, "prev", prevPath, "err", restoreErr)
		} else {
			restorePrev()
		}
		return abortChild("aborting switchover: write unconfirmed state failed",
			fmt.Errorf("upgrade: write unconfirmed state: %w", err))
	}
	cleanupPrevBackup()

	if onSwitched != nil {
		onSwitched()
	}

	// 停止接受新连接，但保持已有 TCP 连接运行直到排空或超过 drain_timeout
	if u.cfg.Hooks.StopAccepting != nil {
		u.cfg.Hooks.StopAccepting()
	}
	u.drainConnections(ctx)

	if u.cfg.Hooks.FlushTraffic != nil {
		u.cfg.Hooks.FlushTraffic()
	}
	return nil
}

func (u *Upgrader) switchoverOpenRC(ctx context.Context, newBinPath, targetVersion string, upgradeID int64, onSwitched func()) error {
	u.cfg.Log.Info("OpenRC environment detected; performing stop-then-restart upgrade with rollback protection",
		"target_version", targetVersion)

	binPath := u.resolveBinPathForSwitchover()
	if binPath == "" {
		return errors.New("upgrade(openrc): target binary path is empty")
	}
	prevPath := binPath + ".prev"
	prevBackupPath := prevPath + ".pre-upgrade"
	hadPrev := false
	if st, err := os.Lstat(prevPath); err == nil && st.Mode().IsRegular() {
		if bErr := atomicReplaceFile(prevPath, prevBackupPath, false); bErr == nil {
			hadPrev = true
		}
	}
	restorePrev := func() {
		if hadPrev {
			_ = os.Rename(prevBackupPath, prevPath)
		} else {
			_ = os.Remove(prevPath)
		}
	}
	cleanupPrevBackup := func() {
		if hadPrev {
			_ = os.Remove(prevBackupPath)
		}
	}
	if err := atomicReplaceFile(binPath, prevPath, false); err != nil {
		cleanupPrevBackup()
		return fmt.Errorf("upgrade(openrc): backup current binary to %s: %w", prevPath, err)
	}
	if err := atomicReplaceFile(newBinPath, binPath, true); err != nil {
		restorePrev()
		return fmt.Errorf("upgrade(openrc): replace binary: %w", err)
	}
	if err := MarkUnconfirmed(u.cfg.DataDir, State{
		UpgradeID:     upgradeID,
		TargetVersion: targetVersion,
		PrevVersion:   u.cfg.CurrentVersion,
		SwitchedAt:    time.Now().Unix(),
		BinPath:       binPath,
		PrevBinPath:   prevPath,
	}); err != nil {
		if restoreErr := atomicReplaceFile(prevPath, binPath, false); restoreErr != nil {
			u.cfg.Log.Error("openrc: restore formal binary from .prev after MarkUnconfirmed failure also failed",
				"bin", binPath, "prev", prevPath, "err", restoreErr)
		} else {
			restorePrev()
		}
		return fmt.Errorf("upgrade(openrc): write unconfirmed state: %w", err)
	}
	cleanupPrevBackup()

	if onSwitched != nil {
		onSwitched()
	}
	if targetVersion != "" && release.IsNewer(u.cfg.CurrentVersion, targetVersion) && u.cfg.Hooks.OnDowngrade != nil {
		u.cfg.Log.Info("downgrade detected in openrc switchover; cleaning up ipblock nftables table",
			"current_version", u.cfg.CurrentVersion, "target_version", targetVersion)
		u.cfg.Hooks.OnDowngrade()
	}
	if u.cfg.Hooks.StopAccepting != nil {
		u.cfg.Hooks.StopAccepting()
	}
	u.drainConnections(ctx)
	if u.cfg.Hooks.FlushTraffic != nil {
		u.cfg.Hooks.FlushTraffic()
	}
	return nil
}

func (u *Upgrader) drainConnections(ctx context.Context) {
	if u.cfg.Hooks.ActiveConns == nil {
		return
	}
	deadline := time.Now().Add(u.cfg.DrainTimeout)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		n := u.cfg.Hooks.ActiveConns()
		if n <= 0 {
			u.cfg.Log.Info("all active connections drained, old agent exiting")
			return
		}
		if time.Now().After(deadline) {
			u.cfg.Log.Warn("drain timeout reached, forcing old agent exit", "remaining_conns", n, "drain_timeout", u.cfg.DrainTimeout)
			return
		}
		select {
		case <-ctx.Done():
			u.cfg.Log.Warn("drain interrupted by context cancellation", "remaining_conns", n)
			return
		case <-ticker.C:
		}
	}
}

func (u *Upgrader) trustedKeys() ([]ed25519.PublicKey, error) {
	if u.cfg.PublicKeysOverride != "" {
		return release.ParsePublicKeys(u.cfg.PublicKeysOverride)
	}
	return release.TrustedKeys()
}

func (u *Upgrader) fetchBytes(ctx context.Context, rawURL string, maxSize int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if u.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+u.cfg.Token)
	}
	resp, err := u.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("response exceeds limit (%d bytes)", maxSize)
	}
	return data, nil
}

func (u *Upgrader) downloadAndHashFile(ctx context.Context, rawURL, dstPath, expectedSHA string, expectedSize int64) error {
	defer runtimeutil.ReleaseMemory()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	if u.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+u.cfg.Token)
	}
	resp, err := u.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("upgrade: download binary: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upgrade: download binary HTTP %d", resp.StatusCode)
	}

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return fmt.Errorf("upgrade: create tmp file: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(resp.Body, maxBinaryBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("upgrade: write binary: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("upgrade: close binary: %w", closeErr)
	}
	if n > maxBinaryBytes {
		return fmt.Errorf("upgrade: binary exceeds max size %d", maxBinaryBytes)
	}
	if expectedSize > 0 && n != expectedSize {
		return fmt.Errorf("upgrade: binary size mismatch: got %d want %d", n, expectedSize)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSHA, strings.TrimSpace(expectedSHA)) {
		return fmt.Errorf("upgrade: binary sha256 mismatch: got %s want %s", gotSHA, expectedSHA)
	}
	return nil
}

func resolveSameOriginURL(masterURL, rawPath string) (string, error) {
	return resolveSameOriginRelURL(masterURL, "", rawPath)
}

// resolveSameOriginRelURL 解析目标 URL 并强制与 masterURL 同源。
// 若 rawPath 是不带前导 "/" 的相对路径且 refURL 非空，则相对于 refURL 所在目录解析（例如 manifest.json 同目录下的二进制）。
func resolveSameOriginRelURL(masterURL, refURL, rawPath string) (string, error) {
	base, err := url.Parse(strings.TrimRight(masterURL, "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", fmt.Errorf("invalid master_url %q", masterURL)
	}
	if strings.HasPrefix(rawPath, "http://") || strings.HasPrefix(rawPath, "https://") {
		u, err := url.Parse(rawPath)
		if err != nil {
			return "", err
		}
		if !strings.EqualFold(u.Scheme, base.Scheme) || !strings.EqualFold(u.Host, base.Host) {
			return "", fmt.Errorf("cross-origin url %q rejected (must match %s://%s)", rawPath, base.Scheme, base.Host)
		}
		return u.String(), nil
	}
	if !strings.HasPrefix(rawPath, "/") && refURL != "" {
		if ref, err := url.Parse(refURL); err == nil {
			if rel, err := url.Parse(rawPath); err == nil {
				resolved := ref.ResolveReference(rel)
				if !strings.EqualFold(resolved.Scheme, base.Scheme) || !strings.EqualFold(resolved.Host, base.Host) {
					return "", fmt.Errorf("cross-origin url %q rejected (must match %s://%s)", resolved.String(), base.Scheme, base.Host)
				}
				return resolved.String(), nil
			}
		}
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	basePath := strings.TrimRight(base.Path, "/")
	if basePath != "" && !strings.HasPrefix(rawPath, basePath+"/") {
		rawPath = basePath + rawPath
	}
	res := *base
	res.Path = rawPath
	res.RawQuery = ""
	res.Fragment = ""
	return res.String(), nil
}
