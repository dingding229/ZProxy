package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
)

const errRemoteTargetChangedNeedSecret = "更换存储地址需重新填写密钥"

func remoteEndpointOrigin(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", strings.ToLower(strings.TrimSpace(raw))
	}
	return strings.ToLower(u.Scheme), strings.ToLower(u.Host)
}

func remoteTargetChanged(cur, next backup.RemoteSettings) bool {
	if strings.TrimSpace(cur.Endpoint) == "" {
		return false
	}
	if cur.Type != "" && next.Type != "" && cur.Type != next.Type {
		return true
	}
	curScheme, curHost := remoteEndpointOrigin(cur.Endpoint)
	nextScheme, nextHost := remoteEndpointOrigin(next.Endpoint)
	return curScheme != nextScheme || curHost != nextHost
}

func secretExplicitlyProvided(v *string) bool {
	if v == nil {
		return false
	}
	s := *v
	return s != "" && s != backup.MaskedSecretValue
}

// checkRemoteSecretOnTargetChange 防止仅更换 type 或 endpoint 主机时继承已保存的加密密钥/口令（H1）。
func checkRemoteSecretOnTargetChange(cur, next backup.RemoteSettings, req backupRemoteSettingsReq) error {
	if !remoteTargetChanged(cur, next) {
		return nil
	}
	if cur.SecretKey != "" && !secretExplicitlyProvided(req.SecretKey) {
		return errors.New(errRemoteTargetChangedNeedSecret)
	}
	if cur.Passphrase != "" && !secretExplicitlyProvided(req.Passphrase) {
		return errors.New(errRemoteTargetChangedNeedSecret)
	}
	return nil
}

func (s *Server) registerBackupRemoteRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /api/backups/remote/settings", s.handlePutBackupRemoteSettings)
	mux.HandleFunc("POST /api/backups/remote/test", s.handleTestBackupRemote)
	mux.HandleFunc("GET /api/backups/remote/files", s.handleListBackupRemoteFiles)
	mux.HandleFunc("POST /api/backups/remote/upload", s.handleUploadBackupRemote)
	mux.HandleFunc("POST /api/backups/remote/restore", s.handleRestoreBackupRemote)
}

type backupRemoteSettingsReq struct {
	Enabled        *bool   `json:"enabled"`
	Type           *string `json:"type"`
	Endpoint       *string `json:"endpoint"`
	Region         *string `json:"region"`
	Bucket         *string `json:"bucket"`
	Path           *string `json:"path"`
	PathStyle      *bool   `json:"path_style"`
	AccessKey      *string `json:"access_key"`
	SecretKey      *string `json:"secret_key"`
	Passphrase     *string `json:"passphrase"`
	Keep           *int    `json:"keep"`
	AllowPrivateIP *bool   `json:"allow_private_ip"`
}

func applyRemoteSettingsReq(base backup.RemoteSettings, req backupRemoteSettingsReq) backup.RemoteSettings {
	cfg := base
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.Type != nil {
		cfg.Type = strings.TrimSpace(strings.ToLower(*req.Type))
	}
	if req.Endpoint != nil {
		cfg.Endpoint = strings.TrimSpace(*req.Endpoint)
	}
	if req.Region != nil {
		cfg.Region = strings.TrimSpace(*req.Region)
	}
	if req.Bucket != nil {
		cfg.Bucket = strings.TrimSpace(*req.Bucket)
	}
	if req.Path != nil {
		cfg.Path = strings.TrimSpace(*req.Path)
	}
	if req.PathStyle != nil {
		cfg.PathStyle = *req.PathStyle
	}
	if req.AccessKey != nil {
		cfg.AccessKey = strings.TrimSpace(*req.AccessKey)
	}
	if req.SecretKey != nil {
		cfg.SecretKey = *req.SecretKey
	}
	if req.Passphrase != nil {
		cfg.Passphrase = *req.Passphrase
	}
	if req.Keep != nil {
		cfg.Keep = *req.Keep
	}
	if req.AllowPrivateIP != nil {
		cfg.AllowPrivateIP = *req.AllowPrivateIP
	}
	return cfg
}

func (s *Server) handlePutBackupRemoteSettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	var req backupRemoteSettingsReq
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid remote backup settings: %v", err))
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid remote backup settings: trailing data")
		return
	}

	// FA-B-M13：串行化异地备份设置的加载-校验-保存。
	s.settingsMu.Lock()
	cur, err := s.backup.LoadRemoteSettings(r.Context())
	if err != nil {
		s.settingsMu.Unlock()
		s.serverError(w, r, "handlePutBackupRemoteSettings", err)
		return
	}
	next := applyRemoteSettingsReq(cur, req)
	if err := checkRemoteSecretOnTargetChange(cur, next, req); err != nil {
		s.settingsMu.Unlock()
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := s.backup.SaveRemoteSettings(r.Context(), next); err != nil {
		s.settingsMu.Unlock()
		if errors.Is(err, backup.ErrInvalidSettings) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverError(w, r, "handlePutBackupRemoteSettings", err)
		return
	}
	s.settingsMu.Unlock()

	saved, err := s.backup.LoadRemoteSettings(r.Context())
	if err != nil {
		s.serverError(w, r, "handlePutBackupRemoteSettings", err)
		return
	}
	masked := saved.Masked()
	s.audit(r.Context(), admin.Username, "backup.remote_settings_update", "backup_remote", map[string]any{
		"enabled":          masked.Enabled,
		"type":             masked.Type,
		"endpoint":         masked.Endpoint,
		"bucket":           masked.Bucket,
		"path":             masked.Path,
		"path_style":       masked.PathStyle,
		"keep":             masked.Keep,
		"allow_private_ip": masked.AllowPrivateIP,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"remote_settings": masked,
	})
}

func (s *Server) handleTestBackupRemote(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	var override *backup.RemoteSettings
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("{}")) {
		var req backupRemoteSettingsReq
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid test payload: %v", err))
			return
		}
		cur, err := s.backup.LoadRemoteSettings(r.Context())
		if err != nil {
			s.serverError(w, r, "handleTestBackupRemote", err)
			return
		}
		merged := applyRemoteSettingsReq(cur, req)
		if err := checkRemoteSecretOnTargetChange(cur, merged, req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		override = &merged
	}

	latencyMs, err := s.backup.TestRemote(r.Context(), override)
	auditDetail := map[string]any{"override": override != nil}
	if override != nil {
		m := override.Masked()
		auditDetail["type"] = m.Type
		auditDetail["endpoint"] = m.Endpoint
	}
	if err != nil {
		auditDetail["ok"] = false
		s.audit(r.Context(), admin.Username, "backup.remote_test", "backup_remote", auditDetail, clientIPString(r))
		if errors.Is(err, backup.ErrInvalidSettings) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "remote_test_failed", err.Error(), "handleTestBackupRemote", err)
		return
	}
	auditDetail["ok"] = true
	auditDetail["latency_ms"] = latencyMs
	s.audit(r.Context(), admin.Username, "backup.remote_test", "backup_remote", auditDetail, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"latency_ms": latencyMs,
	})
}

func (s *Server) handleListBackupRemoteFiles(w http.ResponseWriter, r *http.Request) {
	files, err := s.backup.ListRemote(r.Context())
	incomplete := false
	if err != nil {
		switch {
		case errors.Is(err, backup.ErrRemoteListIncomplete):
			incomplete = true
			s.log.Warn("list remote backups incomplete (pagination limit reached)", "returned", len(files), "request_id", RequestID(r))
		case errors.Is(err, backup.ErrRemoteNotConfigured), errors.Is(err, backup.ErrInvalidSettings):
			writeError(w, http.StatusBadRequest, "remote_not_configured", err.Error())
			return
		default:
			s.serverErrorWithCode(w, r, http.StatusBadGateway, "remote_list_failed", err.Error(), "handleListBackupRemoteFiles", err)
			return
		}
	}
	if files == nil {
		files = []backup.RemoteFile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"files":      files,
		"incomplete": incomplete,
	})
}

func (s *Server) handleUploadBackupRemote(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())

	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !backup.ValidFilename(req.Name) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid backup filename")
		return
	}

	res, err := s.backup.UploadLocalToRemote(r.Context(), req.Name)
	if err != nil {
		switch {
		case errors.Is(err, backup.ErrBusy):
			writeError(w, http.StatusConflict, "backup_busy", "another remote backup upload is already in progress")
		case errors.Is(err, backup.ErrInvalidName):
			writeError(w, http.StatusBadRequest, "bad_request", "invalid backup filename")
		case errors.Is(err, backup.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "backup file not found")
		case errors.Is(err, backup.ErrBackupTooLarge):
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", err.Error())
		case errors.Is(err, backup.ErrRemoteNotConfigured), errors.Is(err, backup.ErrInvalidSettings):
			writeError(w, http.StatusBadRequest, "remote_not_configured", err.Error())
		default:
			s.serverErrorWithCode(w, r, http.StatusBadGateway, "remote_upload_failed", err.Error(), "handleUploadBackupRemote", err)
		}
		return
	}

	s.audit(r.Context(), admin.Username, "backup.remote_upload", res.RemoteName, map[string]any{
		"local_file": res.File,
		"size":       res.Size,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *Server) handleRestoreBackupRemote(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, _ := auth.SessionFromContext(r.Context())
	ip := clientIPString(r)

	if !s.allowSensitiveOp(tokenHash, ip) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}

	var req struct {
		Name       string `json:"name"`
		Password   string `json:"password"`
		Code       string `json:"code"`
		TOTPCode   string `json:"totp_code"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Password == "" || !auth.VerifyPassword(admin.PasswordHash, req.Password) {
		writeError(w, http.StatusForbidden, "invalid_password", "invalid admin password")
		return
	}
	if admin.TOTPEnabled {
		code := strings.TrimSpace(req.Code)
		if code == "" {
			code = strings.TrimSpace(req.TOTPCode)
		}
		if code == "" {
			writeError(w, http.StatusForbidden, "invalid_totp", "totp or recovery code is required")
			return
		}
		if err := s.auth.VerifyAdminTOTP(r.Context(), admin.ID, code); err != nil {
			if errors.Is(err, auth.ErrInvalidTOTP) {
				writeError(w, http.StatusForbidden, "invalid_totp", "invalid totp or recovery code")
				return
			}
			s.serverError(w, r, "handleRestoreBackupRemote", err)
			return
		}
	}

	req.Name = strings.TrimSpace(req.Name)
	if !backup.ValidRemoteFilename(req.Name) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid remote backup filename")
		return
	}

	passOverride := req.Passphrase
	if passOverride == backup.MaskedSecretValue {
		passOverride = ""
	}
	expectedInstID, _ := authDBInstanceIDFromContext(r.Context())
	res, err := s.backup.RestoreFromRemoteWithInstance(r.Context(), req.Name, passOverride, expectedInstID)
	if err != nil {
		switch {
		case errors.Is(err, backup.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "remote backup file not found")
		case errors.Is(err, backup.ErrRemoteNotConfigured), errors.Is(err, backup.ErrInvalidSettings):
			writeError(w, http.StatusBadRequest, "remote_not_configured", err.Error())
		case errors.Is(err, backup.ErrInvalidEncryptedFormat), errors.Is(err, backup.ErrDecryptFailed):
			writeError(w, http.StatusBadRequest, "decrypt_failed", err.Error())
		default:
			s.writeRestoreError(w, r, err)
		}
		return
	}

	s.auth.ClearSessionCookie(w, r)
	s.audit(r.Context(), admin.Username, "backup.remote_restore", req.Name, map[string]any{
		"source":             "remote",
		"pre_restore_backup": res.PreRestoreBackup,
	}, ip)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"pre_restore_backup": res.PreRestoreBackup,
		"relogin_required":   true,
	})
}
