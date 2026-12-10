package subscription

import (
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestRenderSurgeSanitizesInjection(t *testing.T) {
	nodes := []Node{
		{
			Name:     "hk,1=bad\n[Rule]\nFINAL,DIRECT",
			Protocol: wire.ProtoTrojan,
			Server:   "1.2.3.4\nInjected = direct",
			Port:     443,
			Password: "pass,skip-cert-verify=false\nEvil = direct",
			SNI:      "example.com\n[General]",
		},
	}
	out := renderSurge(nodes)
	if strings.Contains(out, "\n[Rule]") || strings.Contains(out, "\nInjected") || strings.Contains(out, "\nEvil") || strings.Contains(out, "\n[General]") || strings.Contains(out, ", skip-cert-verify=false") {
		t.Fatalf("surge output allowed INI/parameter injection:\n%s", out)
	}
}
