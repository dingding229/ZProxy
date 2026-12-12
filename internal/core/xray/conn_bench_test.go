package xray

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
)

type discardMultiWriter struct{}

func (discardMultiWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func BenchmarkLinkConnWrite32KB(b *testing.B) {
	lc := newLinkConn(&transport.Link{Writer: discardMultiWriter{}}, nil, nil, nil)
	payload := make([]byte, 32*1024)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := lc.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}
