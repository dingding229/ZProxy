//go:build pprof

package pprofutil

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"time"
)

// Start starts an opt-in pprof HTTP server when built with -tags pprof
// AND ZPROXY_PPROF_ADDR is explicitly set to a loopback address (e.g. 127.0.0.1:6060).
func Start(ctx context.Context, log *slog.Logger) {
	addr := os.Getenv("ZPROXY_PPROF_ADDR")
	if addr == "" {
		return
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		log.Warn("invalid ZPROXY_PPROF_ADDR, ignoring", "addr", addr, "err", err)
		return
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		log.Warn("refusing non-loopback ZPROXY_PPROF_ADDR", "addr", addr)
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Warn("pprof listen failed", "addr", addr, "err", err)
		return
	}
	log.Info("pprof debug server listening (opt-in)", "addr", ln.Addr().String())

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Warn("pprof server stopped", "err", err)
		}
	}()
}
