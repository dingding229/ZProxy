// Package upgrade 实现 Agent 侧的一键升级：清单与 Ed25519 签名校验、
// 监听 socket fd 传递、平滑切换、systemd sd_notify 通知以及 5 分钟崩溃回滚。
package upgrade

import (
	"fmt"
	"net"
	"os"
	"strings"
)

// Notify 向 systemd 的 NOTIFY_SOCKET 发送状态报文。
// 未在 systemd Type=notify 环境下运行（NOTIFY_SOCKET 为空）时静默返回 nil。
func Notify(state string) error {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return nil
	}
	return NotifySocket(sock, state)
}

// NotifySocket 向指定的 Unix datagram socket 发送 sd_notify 状态报文。
// 支持抽象命名空间（以 "@" 开头）和普通文件路径。
func NotifySocket(socketPath, state string) error {
	if socketPath == "" {
		return nil
	}
	addrName := socketPath
	if strings.HasPrefix(addrName, "@") {
		addrName = "\x00" + addrName[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{
		Name: addrName,
		Net:  "unixgram",
	})
	if err != nil {
		return fmt.Errorf("sd_notify dial %s: %w", socketPath, err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(state)); err != nil {
		return fmt.Errorf("sd_notify write: %w", err)
	}
	return nil
}

// FormatMainPIDReady 构造新进程接管服务时发送给 systemd 的报文。
func FormatMainPIDReady(pid int) string {
	return fmt.Sprintf("MAINPID=%d\nREADY=1", pid)
}
