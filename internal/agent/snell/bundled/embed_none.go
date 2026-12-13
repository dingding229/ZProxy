//go:build !snell_bundled || !linux || (!amd64 && !arm64)

package bundled

var (
	v5Bytes    []byte
	v6Bytes    []byte
	glibcTarGz []byte
)

const glibcLoaderName = ""
