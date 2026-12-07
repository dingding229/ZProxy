// Package buildinfo 保存构建时注入的版本信息：
//
//	go build -ldflags "-X zproxy/internal/buildinfo.Version=v0.1.0 -X zproxy/internal/buildinfo.Commit=abc123 -X zproxy/internal/buildinfo.BuildTime=2026-01-01T00:00:00Z"
package buildinfo

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildTime = ""
)

func String() string {
	if BuildTime != "" {
		return Version + " (" + Commit + ", " + BuildTime + ")"
	}
	return Version + " (" + Commit + ")"
}
