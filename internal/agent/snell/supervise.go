package snell

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"zproxy/internal/logx"
)

const (
	maxSnellSubprocLogBytes = 4 << 20 // 4 MiB
	defaultAdoptedCheckDur  = 3 * time.Second
)

var adoptedCheckInterval = defaultAdoptedCheckDur

func (m *Manager) adoptProc(parentCtx context.Context, dp desiredProc, pid int) *userProc {
	pCtx, cancel := context.WithCancel(parentCtx)
	up := &userProc{
		spec:   dp,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	up.setPID(pid)
	m.log.Info("adopted running snell-server subprocess",
		"inbound", dp.key.tag,
		"user_id", dp.key.userID,
		"port", dp.port,
		"pid", pid,
	)
	go m.superviseAdopted(pCtx, up, pid)
	return up
}

func (m *Manager) superviseAdopted(ctx context.Context, up *userProc, pid int) {
	checkDur := adoptedCheckInterval
	if checkDur <= 0 {
		checkDur = defaultAdoptedCheckDur
	}
	ticker := time.NewTicker(checkDur)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if !up.detached.Load() {
				spec := up.getSpec()
				// 退出前复核 PID 仍对应原 snell 进程，防止 3s 轮询窗口内 PID 复用导致误杀
				if verifyProcess(pid, spec.binPath, spec.configPath) {
					stopPIDGracefully(pid)
				}
				removePIDRecord(spec.configPath)
			}
			up.setPID(0)
			close(up.done)
			return
		case <-ticker.C:
			spec := up.getSpec()
			if !verifyProcess(pid, spec.binPath, spec.configPath) {
				m.log.Warn("adopted snell-server exited, switching to normal supervisor",
					"inbound", spec.key.tag,
					"user_id", spec.key.userID,
					"port", spec.port,
					"pid", pid,
				)
				up.setPID(0)
				removePIDRecord(spec.configPath)
				// 确保配置文件存在后进入常规拉起与退避循环
				_ = writeConfigFileForSpec(spec)
				m.supervise(ctx, up)
				return
			}
		}
	}
}

func (m *Manager) startProc(parentCtx context.Context, dp desiredProc) *userProc {
	pCtx, cancel := context.WithCancel(parentCtx)
	up := &userProc{
		spec:   dp,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go m.supervise(pCtx, up)
	return up
}

func (m *Manager) supervise(ctx context.Context, up *userProc) {
	defer close(up.done)

	backoff := m.baseBackoff
	if backoff <= 0 {
		backoff = initialBackoff
	}
	maxB := m.maxBackoff
	if maxB <= 0 {
		maxB = maxBackoff
	}
	consecutiveFails := 0
	auditFastExits := 0
	fastExitWin := m.auditFastExitWin
	if fastExitWin <= 0 {
		fastExitWin = defaultAuditFastExitWin
	}

	fallbackToNonAudit := func(reason string) {
		updatedSpec := up.updateSpec(func(s *desiredProc) {
			s.auditEnabled = false
			s.auditUID = 0
			s.auditGID = 0
			if s.plainConfigText != "" {
				s.configText = s.plainConfigText
			}
			if s.plainConfigPath != "" {
				s.configPath = s.plainConfigPath
			}
		})
		if werr := writeConfigFileForSpec(updatedSpec); werr != nil {
			m.log.Warn("write fallback non-audit snell config failed",
				"inbound", updatedSpec.key.tag, "user_id", updatedSpec.key.userID, "err", werr)
		}
		m.setRuntimeWarn(updatedSpec.key, reason, true)
		consecutiveFails = 0
		auditFastExits = 0
	}

	for {
		if ctx.Err() != nil {
			return
		}
		startAt := time.Now()
		startErr, runErr := m.runOnce(ctx, up)
		if ctx.Err() != nil {
			return
		}
		ran := time.Since(startAt)
		curSpec := up.getSpec()
		// 1) 审计模式启动遇到权限/凭据错误（EACCES/EPERM）时，立即降级为非审计模式（root 运行、不写审计 DNS）
		if startErr != nil && curSpec.auditEnabled && isAuditStartPermErr(startErr) {
			m.log.Warn("snell-server audit start failed with permission error; falling back to non-audit mode",
				"inbound", curSpec.key.tag,
				"user_id", curSpec.key.userID,
				"port", curSpec.port,
				"bin", curSpec.binPath,
				"err", startErr,
			)
			fallbackToNonAudit(fmt.Sprintf("warning: snell audit start failed for user %d (%v); fell back to non-audit mode", curSpec.key.userID, startErr))
			continue
		}

		err := startErr
		if err == nil {
			err = runErr
		}

		// 2) 审计模式进程在短时间（默认 2s）内连续快速退出 >= 2 次（如配置目录不可穿越导致读取配置失败），
		//    同样自动降级为非审计模式，避免入站因审计问题持续断服。
		if curSpec.auditEnabled {
			if startErr != nil || ran < fastExitWin {
				auditFastExits++
				if auditFastExits >= auditFastExitThresh {
					m.log.Warn("snell-server audit process exited rapidly; falling back to non-audit mode",
						"inbound", curSpec.key.tag,
						"user_id", curSpec.key.userID,
						"port", curSpec.port,
						"fast_exits", auditFastExits,
						"err", err,
					)
					fallbackToNonAudit(fmt.Sprintf("warning: snell audit process exited quickly %d times for user %d (%v); fell back to non-audit mode", auditFastExits, curSpec.key.userID, err))
					continue
				}
			} else {
				auditFastExits = 0
			}
		}

		if ran >= stableRunTime {
			backoff = m.baseBackoff
			if backoff <= 0 {
				backoff = initialBackoff
			}
			consecutiveFails = 1
		} else {
			consecutiveFails++
		}
		if consecutiveFails >= runtimeWarnFailThresh {
			m.setRuntimeWarn(curSpec.key, fmt.Sprintf("warning: snell-server for user %d failed %d times in a row (%v)", curSpec.key.userID, consecutiveFails, err), false)
		}

		exitCode := -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
		logPath := m.subprocessLogPath(curSpec.key)
		tailSummary := readLogTailSummary(logPath, 512)
		m.log.Warn("snell-server exited unexpectedly; scheduling restart",
			"inbound", curSpec.key.tag,
			"user_id", curSpec.key.userID,
			"port", curSpec.port,
			"exit_code", exitCode,
			"log_path", logPath,
			"stderr_tail", tailSummary,
			"consecutive_fails", consecutiveFails,
			"backoff", backoff.String(),
			"err", err,
		)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = nextBackoff(backoff, maxB)
	}
}

func (m *Manager) subprocessLogPath(key procKey) string {
	return filepath.Join(m.dataDir, "snell", key.tag, fmt.Sprintf("user-%d.log", key.userID))
}

func readLogTailSummary(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() <= 0 {
		return ""
	}
	start := fi.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil || len(b) == 0 {
		return ""
	}
	return logx.RedactString(strings.TrimSpace(string(b)))
}

func (m *Manager) openSubprocessLog(key procKey) *os.File {
	logPath := m.subprocessLogPath(key)
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return nil
	}
	// 使用 O_NOFOLLOW 防止符号链接攻击，且放在 root 属主 dataDir 下而非 auditUID 目录内。
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		m.log.Warn("open snell subprocess log failed", "path", logPath, "err", err)
		return nil
	}
	if fi, serr := f.Stat(); serr == nil && fi.Size() > maxSnellSubprocLogBytes {
		_ = f.Truncate(0)
	}
	return f
}

func buildSnellCommand(spec desiredProc) *exec.Cmd {
	if spec.glibcLoader != "" && spec.glibcLibDir != "" {
		return exec.Command(spec.glibcLoader, "--library-path", spec.glibcLibDir, spec.binPath, "-c", spec.configPath)
	}
	return exec.Command(spec.binPath, "-c", spec.configPath)
}

func (m *Manager) runOnce(ctx context.Context, up *userProc) (startErr, runErr error) {
	spec := up.getSpec()
	cmd := buildSnellCommand(spec)
	setProcGroup(cmd)
	if spec.auditEnabled {
		cmd.Dir = filepath.Dir(spec.configPath)
		configureAuditProcess(cmd, spec)
	}

	// 将子进程输出定向至 root 属主 dataDir 下的独立日志文件（避免管道 SIGPIPE 与审计目录符号链接风险）。
	logFile := m.openSubprocessLog(spec.key)
	if logFile != nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}

	startFn := m.startCmdFn
	if startFn == nil {
		startFn = func(c *exec.Cmd) error { return c.Start() }
	}
	if err := startFn(cmd); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return fmt.Errorf("start %s: %w", spec.binPath, err), nil
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	_ = writePIDRecord(spec.configPath, pidRecord{
		PID:        pid,
		BinPath:    spec.binPath,
		ConfigPath: spec.configPath,
		Hash:       hex.EncodeToString(spec.hash[:]),
		Port:       spec.port,
	})
	up.setPID(pid)
	defer func() {
		up.setPID(0)
		if !up.detached.Load() {
			removePIDRecord(up.getSpec().configPath)
		}
	}()

	m.log.Info("snell-server started",
		"inbound", spec.key.tag,
		"user_id", spec.key.userID,
		"port", spec.port,
		"pid", pid,
	)

	waitCh := make(chan error, 1)
	go func() {
		if cmd.Process == nil {
			<-ctx.Done()
			waitCh <- nil
			return
		}
		waitCh <- cmd.Wait()
	}()

	clearDelay := m.healthyClearTime
	if clearDelay <= 0 {
		clearDelay = defaultHealthyClearTime
	}
	healthyTimer := time.NewTimer(clearDelay)
	defer healthyTimer.Stop()

	for {
		select {
		case err := <-waitCh:
			return nil, err
		case <-healthyTimer.C:
			// 进程稳定存活后清除此前的连续失败告警（若处于审计降级则保留降级提示直到配置变更）
			m.clearRuntimeWarn(spec.key, false)
		case <-ctx.Done():
			if up.detached.Load() {
				return nil, nil
			}
			if pid > 0 {
				_ = signalProcGroup(pid, syscall.SIGTERM)
			}
			select {
			case err := <-waitCh:
				return nil, err
			case <-time.After(stopGraceTime):
				if pid > 0 {
					_ = signalProcGroup(pid, syscall.SIGKILL)
				}
				return nil, <-waitCh
			}
		}
	}
}

func nextBackoff(cur, max time.Duration) time.Duration {
	if cur <= 0 {
		return initialBackoff
	}
	n := cur * 2
	if n > max {
		return max
	}
	return n
}

func resolveBinary(version int, bins BinPaths) (string, error) {
	var path string
	switch version {
	case 4, 5:
		path = bins.V5
	case 6:
		path = bins.V6
	default:
		return "", fmt.Errorf("snell: unsupported version %d", version)
	}
	if path == "" {
		return "", fmt.Errorf("snell: binary path for version %d is not configured", version)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("snell: binary %q unavailable: %w", path, err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("snell: binary %q is a directory", path)
	}
	return path, nil
}

func writeConfigFileForSpec(dp desiredProc) error {
	if !dp.auditEnabled {
		return writeConfigFile(dp.configPath, dp.configText)
	}
	userDir := filepath.Dir(dp.configPath)
	tagDir := filepath.Dir(userDir)
	workRoot := filepath.Dir(tagDir)
	// Lstat 校验审计工作根目录及 tag 目录（非符号链接、root 属主、不可被 group/other 写、0711 可穿越）
	if err := ensureSafeRootDir(workRoot, 0o711); err != nil {
		return err
	}
	if err := ensureSafeRootDir(tagDir, 0o711); err != nil {
		return err
	}
	if err := os.MkdirAll(userDir, 0o750); err != nil {
		return err
	}
	if lfi, lerr := os.Lstat(userDir); lerr != nil {
		return lerr
	} else if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return fmt.Errorf("audit user dir %s is not a regular directory", userDir)
	}
	// 审计用户目录属主保持 root:auditGID (0750)，仅允许 auditUID 穿越与只读，禁止建链或覆写防 TOCTOU
	if err := chownAuditPath(userDir, 0, dp.auditGID, 0o750); err != nil {
		slog.Warn("snell audit chown user dir failed",
			"inbound", dp.key.tag, "user_id", dp.key.userID, "path", userDir, "gid", dp.auditGID, "err", err)
	}
	return writeConfigFileWithOwner(dp.configPath, dp.configText, 0, dp.auditGID, 0o640)
}

func writeConfigFile(path, content string) error {
	return writeConfigFileWithOwner(path, content, 0, 0, 0o600)
}

func writeConfigFileWithOwner(path, content string, uid, gid uint32, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// 使用 O_EXCL 临时文件 + fd 级 chmod/chown + rename，避免跟随符号链接
	tmp, err := os.CreateTemp(dir, ".snell-conf-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if uid != 0 || gid != 0 {
		if err := chownAuditFile(tmp, uid, gid); err != nil {
			slog.Warn("snell audit chown config file failed",
				"path", path, "uid", uid, "gid", gid, "err", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}
