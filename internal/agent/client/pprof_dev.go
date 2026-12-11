//go:build pprof

package client

import (
	"log/slog"
	"net/http"
	_ "net/http/pprof"
	"os"
	"strings"
)

func init() {
	addr := strings.TrimSpace(os.Getenv("ZPROXY_PPROF_ADDR"))
	if addr == "" {
		return
	}
	go func() {
		if err := http.ListenAndServe(addr, nil); err != nil {
			slog.Warn("pprof server exited", "addr", addr, "err", err)
		}
	}()
}
