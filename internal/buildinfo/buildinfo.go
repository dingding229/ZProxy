// Package buildinfo 保存构建时注入的版本信息：
//
//	go build -ldflags "-X zproxy/internal/buildinfo.Version=v0.1.0 -X zproxy/internal/buildinfo.Commit=abc123"
package buildinfo

var (
	Version = "dev"
	Commit  = "unknown"
)

func String() string { return Version + " (" + Commit + ")" }
