package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/store"
)

func (s *Server) registerBackupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/backups", s.handleListBackups)
	mux.HandleFunc("PUT /api/backups/settings", s.handlePutBackupSettings)
	mux.HandleFunc("POST /api/backups", s.handleCreateBackup)
	mux.HandleFunc("GET /api/backups/{name}/download", s.handleDownloadBackup)
	mux.HandleFunc("DELETE /api/backups/{name}", s.handleDeleteBackup)
	mux.HandleFunc("POST /api/backups/restore", s.handleRestoreBackup)
	s.registerBackupRemoteRoutes(mux)
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	status, err := s.backup.Status(r.Context())
	if err != nil {
		s.serverError(w, r, "handleListBackups", err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handlePutBackupSettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	var req struct {
		Enabled *bool   `json:"enabled"`
		Time    *string `json:"time"`
		Keep    *int    `json:"keep"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid backup settings payload: %v", err))
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid backup settings payload: trailing data")
		return
	}

	// FA-B-M13：与 handlePutSettings / restoreSettingFromHistory 共用 settingsMu 串行化读写。
	s.settingsMu.Lock()
	cfg, err := s.backup.LoadSettings(r.Context())
	if err != nil {
		s.settingsMu.Unlock()
		s.serverError(w, r, "handlePutBackupSettings", err)
		return
	}
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.Time != nil {
		cfg.Time = strings.TrimSpace(*req.Time)
	}
	if req.Keep != nil {
		cfg.Keep = *req.Keep
	}

	if err := s.backup.SaveSettings(r.Context(), cfg); err != nil {
		s.settingsMu.Unlock()
		if errors.Is(err, backup.ErrInvalidSettings) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverError(w, r, "handlePutBackupSettings", err)
		return
	}
	s.settingsMu.Unlock()

	s.audit(r.Context(), admin.Username, "backup.settings_update", "backup", map[string]any{
		"enabled": cfg.Enabled,
		"time":    cfg.Time,
		"keep":    cfg.Keep,
	}, clientIPString(r))

	status, err := s.backup.Status(r.Context())
	if err != nil {
		s.serverError(w, r, "handlePutBackupSettings", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":          status.Settings,
		"next_scheduled_at": status.NextScheduledAt,
		"timezone":          status.Timezone,
	})
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())

	fi, err := s.backup.CreateManual(r.Context())
	if err != nil {
		if errors.Is(err, backup.ErrBusy) {
			writeError(w, http.StatusConflict, "backup_busy", "another backup or restore operation is in progress")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to create backup", "handleCreateBackup", err)
		return
	}

	s.audit(r.Context(), admin.Username, "backup.create", fi.Name, map[string]any{
		"size": fi.Size,
		"type": fi.Type,
	}, clientIPString(r))

	writeJSON(w, http.StatusCreated, map[string]any{"file": fi})
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	release, ok := acquireSem(s.exportSem)
	if !ok {
		writeError(w, http.StatusTooManyRequests, "export_busy", "too many concurrent downloads, please try again later")
		return
	}
	defer release()

	admin, _, _ := auth.SessionFromContext(r.Context())
	name := r.PathValue("name")

	f, fi, err := s.backup.Open(name)
	if err != nil {
		switch {
		case errors.Is(err, backup.ErrInvalidName):
			writeError(w, http.StatusBadRequest, "bad_request", "invalid backup filename")
		case errors.Is(err, backup.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "backup file not found")
		default:
			s.serverError(w, r, "handleDownloadBackup", err)
		}
		return
	}
	defer f.Close()

	s.audit(r.Context(), admin.Username, "backup.download", fi.Name, map[string]any{
		"size": fi.Size,
	}, clientIPString(r))

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fi.Name))
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(newDeadlineWriter(w, downloadWriteTimeout), f)
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	name := r.PathValue("name")

	if err := s.backup.Delete(name); err != nil {
		switch {
		case errors.Is(err, backup.ErrInvalidName):
			writeError(w, http.StatusBadRequest, "bad_request", "invalid backup filename")
		case errors.Is(err, backup.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "backup file not found")
		default:
			s.serverError(w, r, "handleDeleteBackup", err)
		}
		return
	}

	s.audit(r.Context(), admin.Username, "backup.delete", name, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, _ := auth.SessionFromContext(r.Context())
	ip := clientIPString(r)

	if !s.allowSensitiveOp(tokenHash, ip) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}

	if isMultipartContentType(r.Header.Get("Content-Type")) {
		s.handleRestoreMultipart(w, r, admin, ip)
		return
	}

	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
		TOTPCode string `json:"totp_code"`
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
			s.serverError(w, r, "handleRestoreBackup", err)
			return
		}
	}
	req.Name = strings.TrimSpace(req.Name)
	if !backup.ValidFilename(req.Name) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid backup filename")
		return
	}

	expectedInstID, _ := authDBInstanceIDFromContext(r.Context())
	res, err := s.backup.RestoreFromFileWithInstance(r.Context(), req.Name, expectedInstID)
	if err != nil {
		s.writeRestoreError(w, r, err)
		return
	}

	s.auth.ClearSessionCookie(w, r)
	s.audit(r.Context(), admin.Username, "backup.restore", req.Name, map[string]any{
		"source":             "server",
		"pre_restore_backup": res.PreRestoreBackup,
	}, ip)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"pre_restore_backup": res.PreRestoreBackup,
		"relogin_required":   true,
	})
}

func (s *Server) handleRestoreMultipart(w http.ResponseWriter, r *http.Request, admin store.Admin, ip string) {
	// 限制上传总大小：512 MiB 文件 + 1 MiB 表单开销
	r.Body = http.MaxBytesReader(w, r.Body, backup.MaxUploadSize+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid multipart form")
		return
	}

	var (
		password   string
		totpCode   string
		verified   bool
		uploadName string
		tmpFile    *os.File
	)
	defer func() {
		if tmpFile != nil {
			name := tmpFile.Name()
			_ = tmpFile.Close()
			_ = os.Remove(name)
		}
	}()

	verifyAuth := func() bool {
		if verified {
			return true
		}
		if password == "" || !auth.VerifyPassword(admin.PasswordHash, password) {
			writeError(w, http.StatusForbidden, "invalid_password", "invalid admin password")
			return false
		}
		if admin.TOTPEnabled {
			code := strings.TrimSpace(totpCode)
			if code == "" {
				writeError(w, http.StatusForbidden, "invalid_totp", "totp or recovery code is required")
				return false
			}
			if err := s.auth.VerifyAdminTOTP(r.Context(), admin.ID, code); err != nil {
				if errors.Is(err, auth.ErrInvalidTOTP) {
					writeError(w, http.StatusForbidden, "invalid_totp", "invalid totp or recovery code")
					return false
				}
				s.serverError(w, r, "handleRestoreMultipart", err)
				return false
			}
		}
		verified = true
		return true
	}

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "uploaded backup exceeds 512 MiB limit")
				return
			}
			writeError(w, http.StatusBadRequest, "bad_request", "failed to read multipart form")
			return
		}

		switch part.FormName() {
		case "password":
			raw, readErr := io.ReadAll(io.LimitReader(part, 256))
			_ = part.Close()
			if readErr != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "failed to read password field")
				return
			}
			password = string(raw)
		case "code", "totp_code":
			raw, readErr := io.ReadAll(io.LimitReader(part, 64))
			_ = part.Close()
			if readErr != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "failed to read totp code field")
				return
			}
			totpCode = string(raw)
		case "file":
			// 必须在落盘接收文件前先校验密码（以及启用 TOTP 时的验证码），防止未鉴权落盘 512 MiB。
			if !verifyAuth() {
				_ = part.Close()
				return
			}
			if tmpFile != nil {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "bad_request", "duplicate file field")
				return
			}
			uploadName = part.FileName()
			tmpDir := filepath.Join(s.backup.Dir(), ".tmp")
			if mkErr := os.MkdirAll(tmpDir, 0o700); mkErr != nil {
				_ = part.Close()
				s.serverError(w, r, "handleRestoreMultipart", mkErr)
				return
			}
			f, tmpErr := os.CreateTemp(tmpDir, "upload-*.tmp")
			if tmpErr != nil {
				_ = part.Close()
				s.serverError(w, r, "handleRestoreMultipart", tmpErr)
				return
			}
			_ = f.Chmod(0o600)
			tmpFile = f
			n, copyErr := io.Copy(tmpFile, io.LimitReader(part, backup.MaxUploadSize+1))
			_ = part.Close()
			if copyErr != nil {
				var maxErr *http.MaxBytesError
				if errors.As(copyErr, &maxErr) {
					writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "uploaded backup exceeds 512 MiB limit")
					return
				}
				writeError(w, http.StatusBadRequest, "bad_request", "failed to read uploaded file")
				return
			}
			if n > backup.MaxUploadSize {
				writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "uploaded backup exceeds 512 MiB limit")
				return
			}
		default:
			_, _ = io.Copy(io.Discard, io.LimitReader(part, 1<<20))
			_ = part.Close()
		}
	}

	if !verifyAuth() {
		return
	}
	if tmpFile == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "missing file field")
		return
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		s.serverError(w, r, "handleRestoreMultipart", err)
		return
	}

	expectedInstID, _ := authDBInstanceIDFromContext(r.Context())
	res, err := s.backup.RestoreFromReaderWithInstance(r.Context(), tmpFile, expectedInstID)
	if err != nil {
		s.writeRestoreError(w, r, err)
		return
	}

	target := uploadName
	if target == "" {
		target = "upload"
	}
	s.auth.ClearSessionCookie(w, r)
	s.audit(r.Context(), admin.Username, "backup.restore", target, map[string]any{
		"source":             "upload",
		"pre_restore_backup": res.PreRestoreBackup,
	}, ip)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"pre_restore_backup": res.PreRestoreBackup,
		"relogin_required":   true,
	})
}

func (s *Server) writeRestoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, backup.ErrBusy):
		writeError(w, http.StatusConflict, "backup_busy", "another backup or restore operation is in progress")
	case errors.Is(err, backup.ErrInvalidName):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid backup filename")
	case errors.Is(err, backup.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "backup file not found")
	case errors.Is(err, backup.ErrBackupTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", err.Error())
	case errors.Is(err, backup.ErrInvalidBackup):
		writeError(w, http.StatusBadRequest, "invalid_backup", err.Error())
	case errors.Is(err, backup.ErrStaleDBInstance):
		writeError(w, http.StatusUnauthorized, "unauthorized", "database was restored during request, please sign in again")
	case errors.Is(err, backup.ErrRestoreInProgress):
		writeError(w, http.StatusConflict, "backup_busy", "another restore operation is in progress")
	case errors.Is(err, ErrRestoreDrainTimeout):
		writeError(w, http.StatusServiceUnavailable, "restore_drain_timeout", err.Error())
	case errors.Is(err, store.ErrRestoreUnavailable):
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", err.Error())
	default:
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "failed to restore database", "writeRestoreError", err)
	}
}
