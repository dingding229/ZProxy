//go:build !zproxy_e2e

package extsub

import "testing"

// readTestAllowCIDR 在正式发布构建（!zproxy_e2e）中完全不读取任何测试放行环境变量（CS04）。
// 仅在 go test 单元测试进程内允许测试代码显式传入 explicit CIDR。
func readTestAllowCIDR(explicit string) string {
	if testing.Testing() {
		return explicit
	}
	return ""
}
