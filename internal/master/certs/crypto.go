// Package certs 实现主控证书库、私钥/DNS 凭据加密、Cloudflare DNS-01 ACME 自动签发与续期调度。
package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	CertKeyPurpose = "zproxy-cert-key-v1"
)

// CertMeta 保存从 X.509 证书链中提取的元数据。
type CertMeta struct {
	Domains           []string
	NotBefore         int64
	NotAfter          int64
	Issuer            string
	FingerprintSHA256 string
}

// ParseAndValidateBundle 校验证书与私钥是否匹配、证书未过期、证书链完整，并返回元数据。
func ParseAndValidateBundle(certPEM, keyPEM string, now time.Time) (CertMeta, error) {
	certPEM = strings.TrimSpace(certPEM)
	keyPEM = strings.TrimSpace(keyPEM)
	if certPEM == "" || keyPEM == "" {
		return CertMeta{}, errors.New("cert_pem and key_pem are required")
	}

	tlsCert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return CertMeta{}, fmt.Errorf("cert_pem and key_pem do not match or are invalid: %w", err)
	}
	if len(tlsCert.Certificate) == 0 {
		return CertMeta{}, errors.New("cert_pem contains no certificate")
	}

	chain := make([]*x509.Certificate, 0, len(tlsCert.Certificate))
	for i, der := range tlsCert.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return CertMeta{}, fmt.Errorf("parse certificate #%d: %w", i, err)
		}
		chain = append(chain, c)
	}

	leaf := chain[0]
	if now.After(leaf.NotAfter) {
		return CertMeta{}, errors.New("certificate has expired")
	}

	// 检查证书链完整性：
	// - 若叶子证书为自签证书（Issuer==Subject 且自身公钥验签通过），单张证书即合法；
	//   （注意：不能用 CheckSignatureFrom(leaf)，因为非 CA 自签叶证书会触发 ConstraintViolationError）
	// - 若为 CA 签发证书，要求至少包含中间证书且链中相邻证书签名连贯。
	isSelfSigned := bytes.Equal(leaf.RawIssuer, leaf.RawSubject) &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	if !isSelfSigned {
		if len(chain) < 2 {
			return CertMeta{}, errors.New("certificate chain is incomplete: missing intermediate certificate")
		}
		for i := 0; i < len(chain)-1; i++ {
			if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
				return CertMeta{}, fmt.Errorf("certificate chain broken between cert %d and %d: %w", i, i+1, err)
			}
		}
	}

	domains := extractDomains(leaf)
	sum := sha256.Sum256(leaf.Raw)
	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}

	return CertMeta{
		Domains:           domains,
		NotBefore:         leaf.NotBefore.Unix(),
		NotAfter:          leaf.NotAfter.Unix(),
		Issuer:            issuer,
		FingerprintSHA256: hex.EncodeToString(sum[:]),
	}, nil
}

func extractDomains(leaf *x509.Certificate) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses)+1)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, d := range leaf.DNSNames {
		add(d)
	}
	for _, ip := range leaf.IPAddresses {
		add(ip.String())
	}
	if len(out) == 0 && leaf.Subject.CommonName != "" {
		add(leaf.Subject.CommonName)
	}
	return out
}

// GenerateSelfSigned 生成 ECDSA P-256 自签证书（支持域名与 IP，days 默认 3650）。
func GenerateSelfSigned(domains []string, days int) (certPEM, keyPEM string, meta CertMeta, err error) {
	if len(domains) == 0 {
		return "", "", CertMeta{}, errors.New("at least one domain is required")
	}
	if days <= 0 {
		days = 3650
	}
	if days > 3650 {
		return "", "", CertMeta{}, errors.New("days must be between 1 and 3650")
	}

	var dnsNames []string
	var ipAddrs []net.IP
	var cn string
	for _, raw := range domains {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		if cn == "" {
			cn = d
		}
		if addr, perr := netip.ParseAddr(d); perr == nil {
			ipAddrs = append(ipAddrs, net.IP(addr.Unmap().AsSlice()))
		} else {
			dnsNames = append(dnsNames, d)
		}
	}
	if cn == "" {
		return "", "", CertMeta{}, errors.New("at least one non-empty domain is required")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", CertMeta{}, fmt.Errorf("generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", CertMeta{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(0, 0, days),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", CertMeta{}, fmt.Errorf("create self-signed cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", CertMeta{}, fmt.Errorf("marshal ecdsa key: %w", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	meta, err = ParseAndValidateBundle(certPEM, keyPEM, now)
	return certPEM, keyPEM, meta, err
}
