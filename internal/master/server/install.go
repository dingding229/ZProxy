package server

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"zproxy/internal/master/install"
)

func (s *Server) registerInstallRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /dl/install-agent.sh", s.handleInstallAgentScript)
	mux.HandleFunc("GET /dl/agent/latest/{file}", s.handleDownloadLatestAgentFile)
}

// configuredMasterPublicURL 返回配置的主控外部地址（public_url 或数据库 panel_url + base_path）。
// 未配置时返回空字符串。
func (s *Server) configuredMasterPublicURL(r *http.Request) string {
	base := strings.TrimRight(strings.TrimSpace(s.cfg.PublicURL), "/")
	if base == "" {
		if saved, err := s.store.GetSetting(r.Context(), "panel_url"); err == nil {
			base = strings.TrimRight(strings.TrimSpace(saved), "/")
		}
	}
	if base == "" {
		return ""
	}
	bp := s.cfg.BasePath
	if bp == "/" {
		bp = ""
	}
	return base + bp
}

func (s *Server) handleInstallAgentScript(w http.ResponseWriter, r *http.Request) {
	masterURL := s.configuredMasterPublicURL(r)
	if masterURL == "" {
		writeError(w, http.StatusServiceUnavailable, "public_url_not_configured",
			"主控未配置外部访问地址（public_url），请先在配置文件或系统设置中配置后再获取安装脚本")
		return
	}

	script, err := install.RenderAgentScript(masterURL)
	if err != nil {
		switch {
		case errors.Is(err, install.ErrReleasePublicKeyMissing):
			s.serverErrorWithCode(w, r, http.StatusServiceUnavailable, "release_public_key_missing",
				"主控未内置发布公钥，无法生成安装脚本："+err.Error(), "handleInstallAgentScript", err)
		case errors.Is(err, install.ErrReleasePublicKeyInvalid):
			s.serverErrorWithCode(w, r, http.StatusInternalServerError, "release_public_key_invalid",
				"主控内置发布公钥无法解析，无法生成安装脚本："+err.Error(), "handleInstallAgentScript", err)
		default:
			s.serverErrorWithCode(w, r, http.StatusInternalServerError, "invalid_public_url",
				"主控外部地址（public_url）格式不合法，无法生成安装脚本："+err.Error(), "handleInstallAgentScript", err)
		}
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

// handleDownloadLatestAgentFile 解析 latest 指向的最新版本目录并提供 manifest.json / 二进制下载。
func (s *Server) handleDownloadLatestAgentFile(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	if file == "" || strings.ContainsAny(file, "/\\") || file == "." || file == ".." {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid file")
		return
	}
	_, latest := s.listAgentReleases()
	if latest == "" {
		writeError(w, http.StatusNotFound, "not_found", "no agent release available")
		return
	}
	dir, ok := s.findAgentReleaseDir(latest)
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
