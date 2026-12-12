package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/buildinfo"
	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/store"
	"zproxy/internal/release"
	"zproxy/internal/wire"
)

const defaultSystemAgentDLDir = "/usr/share/zproxy/dl/agent"

var batchUpgradeNodeTimeout = 90 * time.Second

func isUpgradeActiveInProgress(rec store.AgentUpgrade, nowUnix int64) bool {
	switch rec.State {
	case store.UpgradeStatePending, store.UpgradeStateDownloading, store.UpgradeStateSwitching, store.UpgradeStateConnected, store.UpgradeStateReady:
		// 超过 10 分钟未推进的陈旧中间态不永久阻断手动重试
		return rec.StartedAt <= 0 || nowUnix-rec.StartedAt < 600
	case store.UpgradeStateInstalled:
		// R5-08：installed 仍处于观察期，二次安装会覆盖 .prev 破坏回滚点，必须纳入排他槽
		return true
	default:
		return false
	}
}

func sanitizeUpgradeRecordForAPI(rec store.AgentUpgrade) store.AgentUpgrade {
	// R5-18：API 出口双重脱敏与 UTF-8 限长
	rec.Message = logx.SanitizeError("", rec.Message, 512)
	rec.ConflictNote = logx.SanitizeError("", rec.ConflictNote, 512)
	return rec
}

func (s *Server) nodeSupportsUpgradeBind(node store.Node) bool {
	if s.hub != nil {
		if ok, online := s.hub.SupportsUpgradeBindV1(node.ID); online {
			return ok
		}
	}
	if strings.TrimSpace(node.CapabilitiesJSON) == "" {
		return false
	}
	var caps []string
	if json.Unmarshal([]byte(node.CapabilitiesJSON), &caps) != nil {
		return false
	}
	for _, c := range caps {
		if c == wire.CapUpgradeBindV1 {
			return true
		}
	}
	return false
}

type agentReleaseDTO struct {
	Version          string                          `json:"version"`
	CreatedAt        int64                           `json:"created_at"`
	PublishedAt      int64                           `json:"published_at"`
	Source           string                          `json:"source"` // "downloaded" | "bundled"
	Signed           bool                            `json:"signed"`
	ProtocolVersion  int                             `json:"protocol_version,omitempty"`
	MinMasterVersion string                          `json:"min_master_version,omitempty"`
	Compatible       bool                            `json:"compatible"`
	IncompatReason   string                          `json:"incompat_reason,omitempty"`
	Files            map[string]release.ManifestFile `json:"files"`
}

func (s *Server) registerUpgradeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/agent-releases", s.handleListAgentReleases)
	mux.HandleFunc("POST /api/agent-releases/check", s.handleCheckAgentReleases)
	mux.HandleFunc("POST /api/nodes/{id}/upgrade", s.handleTriggerNodeUpgrade)
	mux.HandleFunc("GET /api/nodes/{id}/upgrade", s.handleGetNodeUpgrade)
	mux.HandleFunc("POST /api/upgrades/{id}/cancel", s.handleCancelAgentUpgrade)
	mux.HandleFunc("POST /api/nodes/upgrade", s.handleBatchNodeUpgrade)
	mux.HandleFunc("POST /api/nodes/upgrade-batch", s.handleBatchNodeUpgrade)
	mux.HandleFunc("GET /dl/agent/{version}/{file}", s.handleDownloadAgentFile)
}

type agentDLDir struct {
	Path   string
	Source string // "downloaded" | "bundled"
}

func (s *Server) agentDLDirSpecs() []agentDLDir {
	var dirs []agentDLDir
	// 同一版本优先以数据卷（运行时下载）为准
	if s.cfg != nil && s.cfg.DataDir != "" {
		dirs = append(dirs, agentDLDir{
			Path:   filepath.Join(s.cfg.DownloadDir(), "agent"),
			Source: "downloaded",
		})
	}
	if env := strings.TrimSpace(os.Getenv("ZPROXY_AGENT_DL_DIR")); env != "" {
		dirs = append(dirs, agentDLDir{
			Path:   env,
			Source: "bundled",
		})
	}
	dirs = append(dirs, agentDLDir{
		Path:   defaultSystemAgentDLDir,
		Source: "bundled",
	})
	return dirs
}

func (s *Server) agentDLDirs() []string {
	specs := s.agentDLDirSpecs()
	out := make([]string, 0, len(specs))
	for _, d := range specs {
		out = append(out, d.Path)
	}
	return out
}

func (s *Server) findAgentReleaseDir(version string) (string, bool) {
	if version == "" || strings.ContainsAny(version, "/\\") || version == "." || version == ".." {
		return "", false
	}
	for _, base := range s.agentDLDirs() {
		dir := filepath.Join(base, version)
		if st, err := os.Stat(filepath.Join(dir, "manifest.json")); err == nil && !st.IsDir() {
			return dir, true
		}
	}
	return "", false
}

func (s *Server) listAgentReleases() ([]agentReleaseDTO, string) {
	seen := make(map[string]agentReleaseDTO)
	keys, keyErr := release.TrustedKeys()
	if keyErr != nil && s.log != nil {
		s.log.Error("list agent releases: invalid trusted release public keys", "err", keyErr)
	}

	for _, spec := range s.agentDLDirSpecs() {
		entries, err := os.ReadDir(spec.Path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			ver := e.Name()
			if strings.HasPrefix(ver, ".") {
				continue
			}
			if _, ok := seen[ver]; ok {
				continue
			}
			dir := filepath.Join(spec.Path, ver)
			raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
			if err != nil {
				continue
			}
			m, err := release.ParseManifest(raw)
			if err != nil || m.Version != ver {
				continue
			}
			// FA-J-08：仅在公钥解析成功且 Ed25519 密码学验签通过时才标记 Signed=true，
			// 公钥解析失败或无公钥时绝不因 .sig 非空而误报已签名。
			signed := false
			if keyErr == nil && len(keys) > 0 {
				if sigBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json.sig")); err == nil {
					if release.VerifyManifest(keys, raw, string(sigBytes)) == nil {
						signed = true
					}
				}
			}
			compat, reason := release.CheckCompatibility(m, wire.ProtocolVersion, buildinfo.Version)
			seen[ver] = agentReleaseDTO{
				Version:          m.Version,
				CreatedAt:        m.CreatedAt,
				PublishedAt:      m.CreatedAt,
				Source:           spec.Source,
				Signed:           signed,
				ProtocolVersion:  m.ProtocolVersion,
				MinMasterVersion: m.MinMasterVersion,
				Compatible:       compat,
				IncompatReason:   reason,
				Files:            m.Files,
			}
		}
	}

	out := make([]agentReleaseDTO, 0, len(seen))
	for _, r := range seen {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if release.IsNewer(out[i].Version, out[j].Version) {
			return true
		}
		if release.IsNewer(out[j].Version, out[i].Version) {
			return false
		}
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].Version > out[j].Version
	})
	latest := ""
	for _, r := range out {
		if r.Compatible {
			latest = r.Version
			break
		}
	}
	return out, latest
}

func (s *Server) handleListAgentReleases(w http.ResponseWriter, r *http.Request) {
	releases, latest := s.listAgentReleases()
	writeJSON(w, http.StatusOK, map[string]any{
		"releases": releases,
		"latest":   latest,
	})
}

func (s *Server) handleCheckAgentReleases(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	if s.releaseSync == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "release sync service is not configured")
		return
	}
	res, err := s.releaseSync.CheckNowManual(r.Context())
	if err != nil {
		if errors.Is(err, releasesync.ErrBusy) {
			writeError(w, http.StatusConflict, "release_check_busy", "agent release check is already in progress")
			return
		}
		if errors.Is(err, releasesync.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "release check too frequent, please try again later")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "release_check_failed", "检查更新失败，请稍后重试", "handleCheckAgentReleases", err)
		return
	}
	s.audit(r.Context(), admin.Username, "agent_releases.check", res.Source, map[string]any{
		"checked":    res.Checked,
		"downloaded": res.Downloaded,
		"rejected":   len(res.Rejected),
	}, clientIPString(r))

	releases, latest := s.listAgentReleases()
	writeJSON(w, http.StatusOK, map[string]any{
		"source":     res.Source,
		"checked":    res.Checked,
		"downloaded": res.Downloaded,
		"skipped":    res.Skipped,
		"rejected":   res.Rejected,
		"releases":   releases,
		"latest":     latest,
	})
}

// handleDownloadAgentFile 提供 /dl/agent/{version}/{file} 下载（无需管理员 Cookie，供 Agent 拉取）。
func (s *Server) handleDownloadAgentFile(w http.ResponseWriter, r *http.Request) {
	version := r.PathValue("version")
	file := r.PathValue("file")
	if version == "" || file == "" || strings.ContainsAny(version, "/\\") || strings.ContainsAny(file, "/\\") || file == "." || file == ".." {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid version or file")
		return
	}
	dir, ok := s.findAgentReleaseDir(version)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "agent release not found")
		return
	}
	target := filepath.Join(dir, file)
	st, err := os.Stat(target)
	if err != nil || st.IsDir() {
		writeError(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFile(w, r, target)
}

func (s *Server) validateReleaseForUpgrade(version string) (manifestSHA256 string, errCode string, errMsg string) {
	dir, ok := s.findAgentReleaseDir(version)
	if !ok {
		return "", "not_found", fmt.Sprintf("agent release %q not found", version)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return "", "not_found", "manifest.json not found"
	}
	m, err := release.ParseManifest(raw)
	if err != nil {
		return "", "bad_request", fmt.Sprintf("invalid manifest.json: %v", err)
	}
	// FA-J-12：提前校验目录版本号与 manifest.Version 一致，避免下发到 Agent 后才失败。
	if m.Version != version {
		return "", "bad_request", fmt.Sprintf("manifest version %q does not match requested %q", m.Version, version)
	}
	if compat, reason := release.CheckCompatibility(m, wire.ProtocolVersion, buildinfo.Version); !compat {
		return "", "incompatible_release", fmt.Sprintf("agent release %q is incompatible with master: %s", version, reason)
	}
	keys, err := release.TrustedKeys()
	if err != nil {
		return "", "internal_error", fmt.Sprintf("invalid trusted public keys: %v", err)
	}
	if len(keys) > 0 {
		sigBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json.sig"))
		if err != nil {
			return "", "invalid_signature", "manifest.json.sig is missing"
		}
		if err := release.VerifyManifest(keys, raw, string(sigBytes)); err != nil {
			return "", "invalid_signature", fmt.Sprintf("manifest signature verification failed: %v", err)
		}
	} else if release.AllowUnsignedDevBuild(buildinfo.Version) {
		s.log.Warn("signature verification disabled (dev build without embedded public keys)", "version", version)
	} else {
		return "", "invalid_signature", "release public keys not configured (fail-closed for non-dev build)"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), "", ""
}

func (s *Server) handleTriggerNodeUpgrade(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleTriggerNodeUpgrade", err)
		return
	}
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Version = strings.TrimSpace(req.Version)
	if req.Version == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "version is required")
		return
	}

	manifestSHA, errCode, errMsg := s.validateReleaseForUpgrade(req.Version)
	if errCode != "" {
		status := http.StatusBadRequest
		if errCode == "not_found" {
			status = http.StatusNotFound
		} else if errCode == "internal_error" {
			status = http.StatusInternalServerError
		}
		writeError(w, status, errCode, errMsg)
		return
	}
	if !s.hub.Online(nodeID) {
		writeError(w, http.StatusConflict, "node_offline", "node is offline")
		return
	}
	// FA-J-08 / R5-08：防止同一节点重复并发下发或观察期内覆盖正在进行的任务（事务内亦有唯一槽兜底）。
	if latest, lerr := s.store.GetLatestAgentUpgrade(ctx, nodeID); lerr == nil && isUpgradeActiveInProgress(latest, store.Now()) {
		writeError(w, http.StatusConflict, "upgrade_in_progress", fmt.Sprintf("node already has an upgrade in progress (id=%d, state=%s)", latest.ID, latest.State))
		return
	}

	rec, err := s.dispatchNodeUpgrade(ctx, nodeID, req.Version, manifestSHA)
	if err != nil {
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "node is offline")
			return
		}
		if errors.Is(err, store.ErrUpgradeInProgress) {
			writeError(w, http.StatusConflict, "upgrade_in_progress", err.Error())
			return
		}
		if errors.Is(err, errExpectedSHA256Unknown) {
			writeError(w, http.StatusConflict, "upgrade_target_digest_unknown", err.Error())
			return
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "agent_error", "下发升级任务失败，请稍后重试", "handleTriggerNodeUpgrade", err, "node_id", nodeID)
		return
	}

	s.audit(ctx, admin.Username, "node.upgrade", node.Name, map[string]any{
		"node_id":        nodeID,
		"target_version": req.Version,
		"upgrade_id":     rec.ID,
	}, clientIPString(r))

	writeJSON(w, http.StatusAccepted, sanitizeUpgradeRecordForAPI(rec))
}

func newUpgradeTaskUID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("upg-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}

func (s *Server) resolveExpectedBinarySHA256(ctx context.Context, nodeID int64, version string) string {
	dir, ok := s.findAgentReleaseDir(version)
	if !ok {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return ""
	}
	m, err := release.ParseManifest(raw)
	if err != nil || len(m.Files) == 0 {
		return ""
	}
	if node, err := s.store.GetNode(ctx, nodeID); err == nil && strings.TrimSpace(node.SysInfoJSON) != "" {
		var si wire.SysInfo
		if json.Unmarshal([]byte(node.SysInfoJSON), &si) == nil && strings.TrimSpace(si.Arch) != "" {
			if mf, ok := m.Files["linux-"+strings.TrimSpace(si.Arch)]; ok && strings.TrimSpace(mf.SHA256) != "" {
				return strings.TrimSpace(mf.SHA256)
			}
		}
	}
	if len(m.Files) == 1 {
		for _, mf := range m.Files {
			return strings.TrimSpace(mf.SHA256)
		}
	}
	return ""
}

func (s *Server) dispatchNodeUpgrade(ctx context.Context, nodeID int64, version, manifestSHA string) (store.AgentUpgrade, error) {
	return s.dispatchNodeUpgradeForInstance(ctx, "", 0, false, nodeID, version, manifestSHA)
}

var errExpectedSHA256Unknown = errors.New("cannot determine expected binary sha256 for target node architecture")

func (s *Server) dispatchNodeUpgradeForInstance(
	ctx context.Context,
	expectedDBInstanceID string,
	expectedRestoreGen uint64,
	checkGen bool,
	nodeID int64,
	version, manifestSHA string,
) (store.AgentUpgrade, error) {
	if checkGen && (s.store.RestoreGeneration() != expectedRestoreGen || (expectedDBInstanceID != "" && s.store.CurrentDBInstanceID() != expectedDBInstanceID)) {
		return store.AgentUpgrade{}, store.ErrDBInstanceMismatch
	}
	// FR5-J 2c：节点离线时不预占任务槽，直接返回 ErrNodeOffline。
	if s.hub != nil && !s.hub.Online(nodeID) {
		return store.AgentUpgrade{}, hub.ErrNodeOffline
	}
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		return store.AgentUpgrade{}, err
	}
	legacyMode := !s.nodeSupportsUpgradeBind(node)

	var (
		taskUID     string
		dbInstID    string
		expectedSHA string
		initMsg     = "upgrade dispatched"
	)
	if legacyMode {
		// FR5-J 1：未声明 upgrade.bind.v1 的旧版 Agent 走「旧版兼容模式」，不签发 task_uid/db_instance_id，
		// 允许按数字 ID 或旧协议 AllowLegacyNoID 正常完成在线升级，并在消息与日志中明确标注。
		initMsg = "[legacy] 旧版兼容模式：upgrade dispatched"
	} else {
		dbInstID = expectedDBInstanceID
		if dbInstID == "" {
			dbInstID = s.store.CurrentDBInstanceID()
		}
		taskUID = newUpgradeTaskUID()
		expectedSHA = s.resolveExpectedBinarySHA256(ctx, nodeID, version)
		// R5-07：强绑定任务必须明确预期目标制品摘要，多架构清单无法确定节点架构时拒绝派发。
		if expectedSHA == "" {
			return store.AgentUpgrade{}, fmt.Errorf("%w (node_id=%d, version=%s)", errExpectedSHA256Unknown, nodeID, version)
		}
	}

	rec, err := s.store.CreateAgentUpgradeWithBindingForInstance(
		ctx, expectedDBInstanceID, nodeID, version, store.UpgradeStateDownloading, initMsg,
		taskUID, dbInstID, expectedSHA,
	)
	if err != nil {
		return store.AgentUpgrade{}, err
	}
	if legacyMode && s.log != nil {
		s.log.Info("dispatching agent upgrade in legacy compatible mode",
			"node_id", nodeID, "upgrade_id", rec.ID, "target_version", version, "agent_version", node.AgentVersion)
	}
	if checkGen && (s.store.RestoreGeneration() != expectedRestoreGen || (expectedDBInstanceID != "" && s.store.CurrentDBInstanceID() != expectedDBInstanceID)) {
		return store.AgentUpgrade{}, store.ErrDBInstanceMismatch
	}
	payload := wire.Upgrade{
		UpgradeID:      rec.ID,
		TaskUID:        rec.TaskUID,
		DBInstanceID:   rec.DBInstanceID,
		ExpectedSHA256: rec.ExpectedSHA256,
		Version:        version,
		URL:            fmt.Sprintf("/dl/agent/%s/manifest.json", version),
		SHA256:         manifestSHA,
	}
	if err := s.hub.Send(nodeID, wire.TypeUpgrade, payload); err != nil {
		// FR5-J 2c：派发发送失败时使用独立短超时上下文立即收敛为 failed 释放互斥槽，不因外层 ctx 取消残留占槽记录。
		failCtx, failCancel := context.WithTimeout(context.Background(), 5*time.Second)
		upErr := s.store.UpdateAgentUpgradeStateForInstance(failCtx, expectedDBInstanceID, rec.ID, store.UpgradeStateFailed, err.Error(), true)
		failCancel()
		if upErr != nil && s.log != nil {
			s.log.Warn("mark upgrade failed after hub send error failed", "node_id", nodeID, "upgrade_id", rec.ID, "err", upErr)
		}
		return store.AgentUpgrade{}, err
	}
	return rec, nil
}

// handleCancelAgentUpgrade 将卡住的非终态升级任务标记为 failed 并释放节点级互斥槽（FR5-J 2b）。
func (s *Server) handleCancelAgentUpgrade(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	upgradeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid upgrade id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
	}
	rec, prevState, canceled, err := s.store.CancelAgentUpgrade(ctx, s.store.CurrentDBInstanceID(), upgradeID, req.Reason)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "upgrade task not found")
			return
		}
		s.serverError(w, r, "handleCancelAgentUpgrade", err)
		return
	}
	if !canceled {
		writeError(w, http.StatusConflict, "upgrade_already_finished", fmt.Sprintf("upgrade task %d is already in terminal state %q", upgradeID, prevState))
		return
	}
	targetName := fmt.Sprintf("upgrade#%d", upgradeID)
	if node, nerr := s.store.GetNode(ctx, rec.NodeID); nerr == nil && node.Name != "" {
		targetName = node.Name
	}
	s.audit(ctx, admin.Username, "node.upgrade.cancel", targetName, map[string]any{
		"upgrade_id":     rec.ID,
		"node_id":        rec.NodeID,
		"previous_state": prevState,
		"target_version": rec.TargetVersion,
		"reason":         rec.Message,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"upgrade": sanitizeUpgradeRecordForAPI(rec)})
}

func (s *Server) handleGetNodeUpgrade(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, err := s.store.GetNode(ctx, nodeID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleGetNodeUpgrade", err)
		return
	}
	rec, err := s.store.GetLatestAgentUpgrade(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusOK, map[string]any{"upgrade": nil})
			return
		}
		s.serverError(w, r, "handleGetNodeUpgrade", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"upgrade": sanitizeUpgradeRecordForAPI(rec)})
}

func (s *Server) handleBatchNodeUpgrade(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)

	var req struct {
		NodeIDs []int64 `json:"node_ids"`
		Version string  `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Version = strings.TrimSpace(req.Version)
	if len(req.NodeIDs) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "node_ids is required")
		return
	}
	if req.Version == "" {
		_, latest := s.listAgentReleases()
		if latest == "" {
			writeError(w, http.StatusBadRequest, "no_compatible_release", "no compatible agent release available")
			return
		}
		req.Version = latest
	}

	manifestSHA, errCode, errMsg := s.validateReleaseForUpgrade(req.Version)
	if errCode != "" {
		status := http.StatusBadRequest
		if errCode == "not_found" {
			status = http.StatusNotFound
		} else if errCode == "internal_error" {
			status = http.StatusInternalServerError
		}
		writeError(w, status, errCode, errMsg)
		return
	}

	type batchUpgradeSkip struct {
		NodeID   int64  `json:"node_id"`
		NodeName string `json:"node_name,omitempty"`
		Reason   string `json:"reason"`
	}

	// 去重并校验节点存在；从未连上过或当前离线的节点跳过并在结果里说明原因
	nodeIDs := make([]int64, 0, len(req.NodeIDs))
	skipped := make([]batchUpgradeSkip, 0)
	seen := make(map[int64]bool, len(req.NodeIDs))
	for _, nid := range req.NodeIDs {
		if nid <= 0 || seen[nid] {
			continue
		}
		node, err := s.store.GetNode(ctx, nid)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", fmt.Sprintf("node %d not found", nid))
				return
			}
			s.serverError(w, r, "handleBatchNodeUpgrade", err)
			return
		}
		seen[nid] = true
		if strings.TrimSpace(node.AgentVersion) == "" {
			skipped = append(skipped, batchUpgradeSkip{
				NodeID:   nid,
				NodeName: node.Name,
				Reason:   "node has never connected (agent version unknown)",
			})
			continue
		}
		if s.hub != nil && !s.hub.Online(nid) {
			skipped = append(skipped, batchUpgradeSkip{
				NodeID:   nid,
				NodeName: node.Name,
				Reason:   "node is offline",
			})
			continue
		}
		if latest, lerr := s.store.GetLatestAgentUpgrade(ctx, nid); lerr == nil && isUpgradeActiveInProgress(latest, store.Now()) {
			skipped = append(skipped, batchUpgradeSkip{
				NodeID:   nid,
				NodeName: node.Name,
				Reason:   fmt.Sprintf("node already has an upgrade in progress (id=%d, state=%s)", latest.ID, latest.State),
			})
			continue
		}
		nodeIDs = append(nodeIDs, nid)
	}

	// 批量升级：同时只允许一组批量升级在后台执行，最多 2 个并发，任一失败即停止后续节点
	if len(nodeIDs) > 0 {
		if !s.upgradeInFlight.CompareAndSwap(false, true) {
			writeError(w, http.StatusConflict, "batch_upgrade_in_progress", "a batch upgrade is already in progress")
			return
		}
	}

	// N07：记录当前数据库实例与代次，并在返回 202 前向 bgJobs 注册（恢复维护期间拒绝启动新后台作业）。
	var (
		jobCtx        context.Context
		jobDone       func()
		jobDBInstID   string
		jobRestoreGen uint64
	)
	if len(nodeIDs) > 0 {
		jobDBInstID = s.store.CurrentDBInstanceID()
		jobRestoreGen = s.store.RestoreGeneration()
		var ok bool
		jobCtx, jobDone, ok = s.bgJobs.TryStart("batch_upgrade")
		if !ok {
			s.upgradeInFlight.Store(false)
			writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
			return
		}
	}

	s.audit(ctx, admin.Username, "node.batch_upgrade", req.Version, map[string]any{
		"node_ids":       nodeIDs,
		"skipped":        skipped,
		"target_version": req.Version,
	}, clientIPString(r))

	if len(nodeIDs) > 0 {
		s.bgWg.Add(1)
		go func() {
			defer s.bgWg.Done()
			defer jobDone()
			defer s.upgradeInFlight.Store(false)
			s.runBatchUpgradeForInstance(jobCtx, jobDBInstID, jobRestoreGen, nodeIDs, req.Version, manifestSHA)
		}()
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":             true,
		"node_ids":       nodeIDs,
		"skipped":        skipped,
		"target_version": req.Version,
	})
}

func (s *Server) runBatchUpgrade(parentCtx context.Context, nodeIDs []int64, version, manifestSHA string) {
	s.runBatchUpgradeForInstance(parentCtx, s.store.CurrentDBInstanceID(), s.store.RestoreGeneration(), nodeIDs, version, manifestSHA)
}

func (s *Server) runBatchUpgradeForInstance(parentCtx context.Context, expectedDBInstanceID string, expectedRestoreGen uint64, nodeIDs []int64, version, manifestSHA string) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	isSameInstance := func() bool {
		if expectedDBInstanceID != "" && s.store.CurrentDBInstanceID() != expectedDBInstanceID {
			return false
		}
		return s.store.RestoreGeneration() == expectedRestoreGen
	}
	const maxConcurrency = 2
	sem := make(chan struct{}, maxConcurrency)
	var failed atomic.Bool
	var wg sync.WaitGroup

loop:
	for _, nid := range nodeIDs {
		if failed.Load() || parentCtx.Err() != nil || !isSameInstance() {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-parentCtx.Done():
			break loop
		}
		if failed.Load() || parentCtx.Err() != nil || !isSameInstance() {
			<-sem
			break
		}
		wg.Add(1)
		go func(nodeID int64) {
			defer wg.Done()
			defer func() { <-sem }()

			timeout := batchUpgradeNodeTimeout
			if timeout <= 0 {
				timeout = 90 * time.Second
			}
			ctx, cancel := context.WithTimeout(parentCtx, timeout)
			defer cancel()

			rec, err := s.dispatchNodeUpgradeForInstance(ctx, expectedDBInstanceID, expectedRestoreGen, true, nodeID, version, manifestSHA)
			if err != nil {
				if s.log != nil {
					s.log.Warn("batch upgrade dispatch failed; stopping remaining nodes",
						"node_id", nodeID, "target_version", version, "err", err)
				}
				failed.Store(true)
				return
			}
			// 轮询等待该节点升级完成或失败
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			var pollErrLogged bool
			for {
				select {
				case <-ctx.Done():
					// FA-J-02：超时只停止批次等待，仅对非终态且未进入 installed 的记录条件更新提示信息，
					// 不覆盖为终态 failed，确保超时后到达的 installed/confirmed 仍被主控采纳。
					if parentCtx.Err() == nil && isSameInstance() {
						s.log.Warn("batch upgrade timed out", "node_id", nodeID, "upgrade_id", rec.ID, "version", version)
						upCtx, upCancel := context.WithTimeout(context.Background(), 5*time.Second)
						_, upErr := s.store.UpdateAgentUpgradeMessageIfInStates(
							upCtx,
							expectedDBInstanceID,
							rec.ID,
							[]string{
								store.UpgradeStatePending,
								store.UpgradeStateDownloading,
								store.UpgradeStateSwitching,
								store.UpgradeStateConnected,
								store.UpgradeStateReady,
							},
							"batch upgrade wait timed out; awaiting agent report",
						)
						upCancel()
						if upErr != nil && s.log != nil {
							s.log.Warn("batch upgrade timeout message update failed",
								"node_id", nodeID, "upgrade_id", rec.ID, "err", upErr)
						}
					}
					if s.log != nil {
						s.log.Warn("batch upgrade node wait timed out; stopping remaining nodes",
							"node_id", nodeID, "upgrade_id", rec.ID, "target_version", version)
					}
					failed.Store(true)
					return
				case <-ticker.C:
					if !isSameInstance() {
						failed.Store(true)
						return
					}
					cur, err := s.store.GetLatestAgentUpgrade(ctx, nodeID)
					if err != nil {
						if !pollErrLogged && ctx.Err() == nil {
							pollErrLogged = true
							s.log.Warn("batch upgrade poll status failed", "node_id", nodeID, "upgrade_id", rec.ID, "err", err)
						}
						continue
					}
					if cur.ID != rec.ID {
						continue
					}
					switch cur.State {
					case store.UpgradeStateInstalled, store.UpgradeStateSucceeded:
						if s.log != nil {
							s.log.Info("batch upgrade node reached ready/installed state",
								"node_id", nodeID, "upgrade_id", rec.ID, "state", cur.State, "target_version", version)
						}
						return
					case store.UpgradeStateFailed, store.UpgradeStateRolledBack:
						if s.log != nil {
							s.log.Warn("batch upgrade node failed; stopping remaining nodes",
								"node_id", nodeID, "upgrade_id", rec.ID, "state", cur.State, "message", cur.Message)
						}
						failed.Store(true)
						return
					}
				}
			}
		}(nid)
	}
	wg.Wait()
}
