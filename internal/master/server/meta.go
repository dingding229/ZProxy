package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"zproxy/internal/buildinfo"
	"zproxy/internal/release"
	"zproxy/internal/wire"
)

type metaDTO struct {
	Version             string `json:"version"`
	Commit              string `json:"commit,omitempty"`
	ProtocolVersion     int    `json:"protocol_version"`
	BundledAgentVersion string `json:"bundled_agent_version"`
	BuildTime           string `json:"build_time,omitempty"`
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	commit := strings.TrimSpace(buildinfo.Commit)
	if commit == "unknown" {
		commit = ""
	}
	writeJSON(w, http.StatusOK, metaDTO{
		Version:             buildinfo.Version,
		Commit:              commit,
		ProtocolVersion:     wire.ProtocolVersion,
		BundledAgentVersion: s.bundledAgentVersion(),
		BuildTime:           strings.TrimSpace(buildinfo.BuildTime),
	})
}

// bundledAgentVersion 扫描主控内置的 Agent 发布目录（source=="bundled"），返回最新版本号；无内置版本时返回空串。
func (s *Server) bundledAgentVersion() string {
	bestCompat := ""
	bestAny := ""
	for _, spec := range s.agentDLDirSpecs() {
		if spec.Source != "bundled" {
			continue
		}
		entries, err := os.ReadDir(spec.Path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			ver := e.Name()
			raw, err := os.ReadFile(filepath.Join(spec.Path, ver, "manifest.json"))
			if err != nil {
				continue
			}
			m, err := release.ParseManifest(raw)
			if err != nil || m.Version != ver {
				continue
			}
			if bestAny == "" || release.IsNewer(m.Version, bestAny) {
				bestAny = m.Version
			}
			if compat, _ := release.CheckCompatibility(m, wire.ProtocolVersion, buildinfo.Version); compat {
				if bestCompat == "" || release.IsNewer(m.Version, bestCompat) {
					bestCompat = m.Version
				}
			}
		}
	}
	if bestCompat != "" {
		return bestCompat
	}
	return bestAny
}
