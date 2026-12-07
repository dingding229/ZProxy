// Package all 通过空导入注册全部协议入站。新增协议时在此追加一行。
package all

import (
	_ "zproxy/internal/core/hysteria2"
	_ "zproxy/internal/core/proto/anytls"
	_ "zproxy/internal/core/proto/socks5"
	_ "zproxy/internal/core/proto/ss2022"
	_ "zproxy/internal/core/xray"
)
