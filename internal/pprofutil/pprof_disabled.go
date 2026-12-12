//go:build !pprof

package pprofutil

import (
	"context"
	"log/slog"
)

// Start is a no-op unless built with -tags pprof.
func Start(_ context.Context, _ *slog.Logger) {}
