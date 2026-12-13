package snell

import (
	"reflect"
	"testing"
)

func TestBuildSnellCommandWithAndWithoutGlibcLoader(t *testing.T) {
	direct := buildSnellCommand(desiredProc{
		binPath:    "/usr/local/lib/zproxy-agent/snell/abc/snell-server-v6",
		configPath: "/var/lib/zproxy-agent/snell/in1/user-1.conf",
	})
	wantDirect := []string{
		"/usr/local/lib/zproxy-agent/snell/abc/snell-server-v6",
		"-c",
		"/var/lib/zproxy-agent/snell/in1/user-1.conf",
	}
	if !reflect.DeepEqual(direct.Args, wantDirect) {
		t.Fatalf("direct cmd.Args = %v, want %v", direct.Args, wantDirect)
	}

	viaLoader := buildSnellCommand(desiredProc{
		binPath:      "/usr/local/lib/zproxy-agent/snell-audit/snell-server-v6-abc",
		glibcLoader:  "/usr/local/lib/zproxy-agent/glibc/1234567890ab/ld-linux-x86-64.so.2",
		glibcLibDir:  "/usr/local/lib/zproxy-agent/glibc/1234567890ab",
		configPath:   "/var/lib/zproxy-agent-audit/snell/in1/user-1.conf",
		auditEnabled: true,
	})
	wantLoader := []string{
		"/usr/local/lib/zproxy-agent/glibc/1234567890ab/ld-linux-x86-64.so.2",
		"--library-path",
		"/usr/local/lib/zproxy-agent/glibc/1234567890ab",
		"/usr/local/lib/zproxy-agent/snell-audit/snell-server-v6-abc",
		"-c",
		"/var/lib/zproxy-agent-audit/snell/in1/user-1.conf",
	}
	if !reflect.DeepEqual(viaLoader.Args, wantLoader) {
		t.Fatalf("glibc loader cmd.Args = %v, want %v", viaLoader.Args, wantLoader)
	}
}
