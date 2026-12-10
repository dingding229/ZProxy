package diag

import (
	"encoding/json"
	"testing"
)

func TestExtractInboundCertPEMAnyTLSStringSecurity(t *testing.T) {
	// AnyTLS TLS 模式：security 为字符串 "tls"，证书在顶层 cert_pem
	anytlsTLS := json.RawMessage(`{"security":"tls","cert_pem":"-----BEGIN CERTIFICATE-----\nTLS\n-----END CERTIFICATE-----"}`)
	if got := extractInboundCertPEM(anytlsTLS); got == "" {
		t.Fatalf("expected cert_pem extracted for AnyTLS string security=tls")
	}

	// AnyTLS Reality 偷自己模式：security 为字符串 "reality"，证书在顶层 reality.self_cert_pem
	anytlsReality := json.RawMessage(`{"security":"reality","reality":{"self_cert_pem":"-----BEGIN CERTIFICATE-----\nREALITY\n-----END CERTIFICATE-----"}}`)
	if got := extractInboundCertPEM(anytlsReality); got == "" {
		t.Fatalf("expected reality.self_cert_pem extracted for AnyTLS string security=reality")
	}

	// Xray 嵌套对象 security.tls.cert_pem 保持兼容
	xrayTLS := json.RawMessage(`{"security":{"tls":{"cert_pem":"-----BEGIN CERTIFICATE-----\nXRAY\n-----END CERTIFICATE-----"}}}`)
	if got := extractInboundCertPEM(xrayTLS); got == "" {
		t.Fatalf("expected security.tls.cert_pem extracted for Xray object security")
	}
}
