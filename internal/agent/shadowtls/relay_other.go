//go:build !unix

package shadowtls

import (
	"io"
	"net"
)

func copyFromTCPConn(dst io.Writer, src *net.TCPConn, onChunk func(uint64)) error {
	return copyAdaptive(dst, src, onChunk)
}
