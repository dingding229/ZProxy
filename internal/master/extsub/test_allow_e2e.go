//go:build zproxy_e2e

package extsub

import (
	"os"
	"strings"
)

// TestAllowCIDREnv 仅在带上 -tags zproxy_e2e 的测试构建中编译生效（CS04）。
const TestAllowCIDREnv = "ZPROXY_EXTSUB_TEST_ALLOW_CIDR"

func readTestAllowCIDR(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	return strings.TrimSpace(os.Getenv(TestAllowCIDREnv))
}
