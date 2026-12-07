// Package fdpass 定义平滑升级期间入站与转发共享的监听 FD 传递与停收接口。
// 放在 internal/core/fdpass 以保持依赖单向（agent -> core）。
package fdpass

import (
	"context"
	"net"
	"os"
)

// Provider 由新进程的 FDStore 实现，供入站/转发在 Start 时认领继承的监听 socket。
type Provider interface {
	TakeTCP(tag, listen string, port int) (*net.TCPListener, bool)
	TakeUDP(tag, listen string, port int) (*net.UDPConn, bool)
}

// ExportedFD 表示一个导出的监听 socket 副本及其元信息。
type ExportedFD struct {
	Tag     string
	Network string // "tcp" 或 "udp"
	Listen  string
	Port    int
	File    *os.File
}

// Exporter 由支持 FD 传递的入站实现，用于在平滑升级时导出监听 socket 副本。
type Exporter interface {
	ExportListeners() ([]ExportedFD, error)
}

// AcceptStopper 由支持平滑排空的入站实现：停止接受新连接，但不取消已有存量连接。
type AcceptStopper interface {
	StopAccepting() error
}

type ctxKey struct{}

// WithProvider 将 FD Provider 注入 context，供 core.Inbound.Start(ctx) 认领继承的监听 FD。
func WithProvider(ctx context.Context, p Provider) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext 从 context 取出 FD Provider；未注入时返回 nil。
func FromContext(ctx context.Context) Provider {
	if ctx == nil {
		return nil
	}
	p, _ := ctx.Value(ctxKey{}).(Provider)
	return p
}
