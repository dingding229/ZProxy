//go:build !unix

package router

import (
	"context"
	"net"
	"syscall"
)

const hasUnixSyscallWait = false

var onTCPBufChange func(delta int64)

func (r *Router) copyFromTCPConn(ctx context.Context, dst net.Conn, src *net.TCPConn, b *Bucket, onBytes func(uint64), touch func()) error {
	return r.copyAdaptive(ctx, dst, src, b, onBytes, touch)
}

func waitReadablePacket(syscall.RawConn) error {
	return nil
}
