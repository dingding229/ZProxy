package anytls

import (
	"io"
	"testing"
)

func BenchmarkWriteFrame(b *testing.B) {
	cases := []struct {
		name string
		size int
	}{
		{"Control_0B", 0},
		{"Small_64B", 64},
		{"Medium_4KB", 4 * 1024},
		{"Chunk_16KB", 16 * 1024},
		{"Chunk_32KB", 32 * 1024},
		{"Max_64KB", maxFramePayload},
	}
	for _, tc := range cases {
		payload := make([]byte, tc.size)
		f := Frame{Command: CmdPSH, StreamID: 1, Data: payload}
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(frameHeaderSize + tc.size))
			for i := 0; i < b.N; i++ {
				if err := WriteFrame(io.Discard, f); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
