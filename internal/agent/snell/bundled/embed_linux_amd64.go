//go:build snell_bundled && linux && amd64

package bundled

import _ "embed"

//go:embed bin/linux_amd64/snell-server-v5
var v5Bytes []byte

//go:embed bin/linux_amd64/snell-server-v6
var v6Bytes []byte

//go:embed bin/linux_amd64/glibc-runtime.tar.gz
var glibcTarGz []byte

const glibcLoaderName = "ld-linux-x86-64.so.2"
