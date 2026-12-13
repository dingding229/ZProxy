//go:build snell_bundled && linux && arm64

package bundled

import _ "embed"

//go:embed bin/linux_arm64/snell-server-v5
var v5Bytes []byte

//go:embed bin/linux_arm64/snell-server-v6
var v6Bytes []byte

//go:embed bin/linux_arm64/glibc-runtime.tar.gz
var glibcTarGz []byte

const glibcLoaderName = "ld-linux-aarch64.so.1"
