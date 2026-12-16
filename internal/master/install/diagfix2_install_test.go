package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// extractNFTInstallBlock 从渲染后的安装脚本截取非 OpenWrt 的 nftables 自动安装片段，
// 配合假 PATH 中的 apt-get/nft stub 在子 shell 中直接执行验证。
func extractNFTInstallBlock(t *testing.T, script string) string {
	t.Helper()
	startMarker := "# 普通 Linux（systemd / OpenRC）：未安装 nft 时按系统包管理器自动安装 nftables；"
	endMarker := "WORK_DIR=\"$(mktemp -d)\""
	i := strings.Index(script, startMarker)
	if i < 0 {
		t.Fatalf("rendered script missing Linux nftables install block")
	}
	j := strings.Index(script[i:], endMarker)
	if j < 0 {
		t.Fatalf("rendered script missing WORK_DIR marker after nftables block")
	}
	block := strings.TrimSpace(script[i : i+j])
	// 去掉闭合的 fi（属于外层 if [ "$INIT_SYS" = "procd" ]）
	block = strings.TrimSuffix(block, "fi")
	return "#!/bin/sh\nset -eu\n" + strings.TrimSpace(block) + "\necho CONTINUE_INSTALL_OK\n"
}

func TestInstallScriptNFTablesAutoInstall(t *testing.T) {
	script, err := RenderAgentScript("https://panel.demo.example.com")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}

	// OpenWrt 提示应包含 Snell 流量统计说明
	if !strings.Contains(script, "Snell 流量统计、端口防护、IP 屏蔽与端口跳跃需要 nftables") {
		t.Fatalf("OpenWrt hint should mention Snell traffic accounting")
	}
	// 不得启用/启动发行版 nftables 服务，也不得 flush 规则或使用 pacman -Sy（部分升级风险）
	for _, forbidden := range []string{
		"systemctl enable nftables",
		"systemctl start nftables",
		"rc-service nftables start",
		"nft flush ruleset",
		"pacman -Sy",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("install script must not contain %q", forbidden)
		}
	}
	if !strings.Contains(script, "pacman -S --noconfirm --needed nftables") {
		t.Fatalf("expected pacman -S --noconfirm --needed nftables in install script")
	}

	snippet := extractNFTInstallBlock(t, script)

	t.Run("apt-get_success", func(t *testing.T) {
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(tmp, "apt.log")
		// 假 apt-get：install 时顺带创建假 nft 二进制
		aptStub := "#!/bin/sh\necho \"$*\" >> " + logFile + "\n" +
			"for a in \"$@\"; do\n" +
			"  if [ \"$a\" = \"nftables\" ]; then\n" +
			"    printf '#!/bin/sh\\nexit 0\\n' > " + filepath.Join(binDir, "nft") + "\n" +
			"    chmod +x " + filepath.Join(binDir, "nft") + "\n" +
			"  fi\n" +
			"done\nexit 0\n"
		if err := os.WriteFile(filepath.Join(binDir, "apt-get"), []byte(aptStub), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("/bin/sh", "-c", snippet)
		cmd.Env = []string{"PATH=" + binDir + ":/bin:/usr/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("snippet failed: %v\n%s", err, string(out))
		}
		s := string(out)
		if !strings.Contains(s, "已安装 nftables") || !strings.Contains(s, "CONTINUE_INSTALL_OK") {
			t.Fatalf("unexpected output: %s", s)
		}
		aptLog, _ := os.ReadFile(logFile)
		if !strings.Contains(string(aptLog), "install -y -qq nftables") {
			t.Fatalf("expected apt-get install nftables, got %q", string(aptLog))
		}
	})

	t.Run("apt-get_failure_warns_and_continues", func(t *testing.T) {
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		aptStub := "#!/bin/sh\nexit 100\n"
		if err := os.WriteFile(filepath.Join(binDir, "apt-get"), []byte(aptStub), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("/bin/sh", "-c", snippet)
		cmd.Env = []string{"PATH=" + binDir + ":/bin:/usr/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("snippet should not abort install on apt-get failure: %v\n%s", err, string(out))
		}
		s := string(out)
		if !strings.Contains(s, "警告:") || !strings.Contains(s, "apt-get update && apt-get install -y nftables") || !strings.Contains(s, "CONTINUE_INSTALL_OK") {
			t.Fatalf("expected warning + manual hint + continue, got:\n%s", s)
		}
	})

	t.Run("no_pkg_manager_warns_and_continues", func(t *testing.T) {
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		// 仅使用空 PATH（POSIX sh 内置 command/echo 不依赖外部 PATH）
		cmd := exec.Command("/bin/sh", "-c", snippet)
		cmd.Env = []string{"PATH=" + binDir}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("snippet should not abort when no pkg manager exists: %v\n%s", err, string(out))
		}
		s := string(out)
		if !strings.Contains(s, "警告:") || !strings.Contains(s, "请手动安装 nftables") || !strings.Contains(s, "CONTINUE_INSTALL_OK") {
			t.Fatalf("expected manual install warning + continue, got:\n%s", s)
		}
	})

	t.Run("piped_stdin_not_consumed_by_pkg_manager", func(t *testing.T) {
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		// 假 apt-get 会读光标准输入（模拟 curl ... | sh 下包管理器或 postinst 读 stdin）
		aptStub := "#!/bin/sh\ncat >/dev/null\n" +
			"for a in \"$@\"; do\n" +
			"  if [ \"$a\" = \"nftables\" ]; then\n" +
			"    printf '#!/bin/sh\\nexit 0\\n' > " + filepath.Join(binDir, "nft") + "\n" +
			"    chmod +x " + filepath.Join(binDir, "nft") + "\n" +
			"  fi\n" +
			"done\nexit 0\n"
		if err := os.WriteFile(filepath.Join(binDir, "apt-get"), []byte(aptStub), 0o755); err != nil {
			t.Fatal(err)
		}

		// 以管道方式把脚本当作 /bin/sh 的 stdin 执行，后面追加一个标记命令
		pipedScript := snippet + "\necho AFTER_PIPE_STEP_OK\n"
		cmd := exec.Command("/bin/sh")
		cmd.Stdin = strings.NewReader(pipedScript)
		cmd.Env = []string{"PATH=" + binDir + ":/bin:/usr/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("piped script failed: %v\n%s", err, string(out))
		}
		s := string(out)
		if !strings.Contains(s, "CONTINUE_INSTALL_OK") || !strings.Contains(s, "AFTER_PIPE_STEP_OK") {
			t.Fatalf("package manager consumed piped stdin and aborted subsequent steps; output:\n%s", s)
		}
	})
}
