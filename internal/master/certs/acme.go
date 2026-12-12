package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"zproxy/internal/master/store"
)

const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"

	SettingACMEDirectory = "acme.directory_url"
	SettingACMEEmail     = "acme.default_email"
)

// ACMEIssueResult 是单次 ACME 签发/续期的结果。
type ACMEIssueResult struct {
	CertPEM       string
	KeyPEM        string
	Meta          CertMeta
	ACMEAccountID int64
}

func (s *Service) getOrCreateACMEClient(ctx context.Context, dirURL, email string, logStep func(string)) (*acme.Client, int64, error) {
	dirURL = strings.TrimSpace(dirURL)
	if dirURL == "" {
		dirURL = LetsEncryptProduction
	}
	email = strings.TrimSpace(email)

	var acctKey *ecdsa.PrivateKey
	var existingKID string
	var acctID int64

	existing, err := s.store.GetACMEAccount(ctx, dirURL, email)
	if err == nil && !existing.NeedsReentry {
		plain, derr := s.DecryptKey(existing.KeyPEMEnc)
		if derr == nil {
			block, _ := pem.Decode(plain)
			if block != nil {
				if k, perr := x509.ParseECPrivateKey(block.Bytes); perr == nil {
					acctKey = k
					existingKID = existing.KID
					acctID = existing.ID
					logStep("reusing existing ACME account")
				}
			}
		}
	}

	client := &acme.Client{
		DirectoryURL: dirURL,
		HTTPClient:   s.acmeHTTPClient,
	}

	if acctKey == nil {
		logStep("creating new ECDSA P-256 ACME account key")
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, 0, fmt.Errorf("generate acme account key: %w", err)
		}
		acctKey = k
	}
	client.Key = acctKey

	if existingKID == "" {
		logStep("registering ACME account with directory")
		acct := &acme.Account{}
		if email != "" {
			acct.Contact = []string{"mailto:" + email}
		}
		reg, err := client.Register(ctx, acct, acme.AcceptTOS)
		if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
			return nil, 0, fmt.Errorf("acme register: %w", err)
		}
		if reg != nil {
			existingKID = reg.URI
		} else if existingReg, gerr := client.GetReg(ctx, ""); gerr == nil && existingReg != nil {
			existingKID = existingReg.URI
		}

		keyDER, err := x509.MarshalECPrivateKey(acctKey)
		if err != nil {
			return nil, 0, fmt.Errorf("marshal acme account key: %w", err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		encKey, err := s.EncryptKey(keyPEM)
		if err != nil {
			return nil, 0, err
		}
		saved, err := s.store.UpsertACMEAccount(ctx, store.ACMEAccount{
			DirectoryURL: dirURL,
			Email:        email,
			KeyPEMEnc:    encKey,
			KID:          existingKID,
		})
		if err != nil {
			return nil, 0, err
		}
		acctID = saved.ID
	}

	return client, acctID, nil
}

func (s *Service) issueACME(
	ctx context.Context,
	domains []string,
	dirURL, email string,
	provider DNSProvider,
	skipPropagationWait bool,
	logStep func(string),
) (ACMEIssueResult, error) {
	if len(domains) == 0 {
		return ACMEIssueResult{}, errors.New("at least one domain is required")
	}

	client, acctID, err := s.getOrCreateACMEClient(ctx, dirURL, email, logStep)
	if err != nil {
		return ACMEIssueResult{}, err
	}

	logStep(fmt.Sprintf("creating ACME order for %s", strings.Join(domains, ", ")))
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return ACMEIssueResult{}, fmt.Errorf("acme authorize order: %w", err)
	}

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return ACMEIssueResult{}, fmt.Errorf("acme get authorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			logStep(fmt.Sprintf("authorization already valid for %s", authz.Identifier.Value))
			continue
		}

		var dnsChal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				dnsChal = ch
				break
			}
		}
		if dnsChal == nil {
			return ACMEIssueResult{}, fmt.Errorf("acme: no dns-01 challenge offered for %s", authz.Identifier.Value)
		}

		txtVal, err := client.DNS01ChallengeRecord(dnsChal.Token)
		if err != nil {
			return ACMEIssueResult{}, fmt.Errorf("compute dns-01 record: %w", err)
		}
		fqdn := "_acme-challenge." + strings.TrimPrefix(authz.Identifier.Value, "*.") + "."

		logStep(fmt.Sprintf("presenting DNS-01 TXT record for %s", fqdn))
		if err := provider.Present(ctx, fqdn, txtVal); err != nil {
			return ACMEIssueResult{}, fmt.Errorf("dns present %s: %w", fqdn, err)
		}
		// 确保挑战结束后清理 TXT 记录
		cleanupFQDN, cleanupVal := fqdn, txtVal
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if cerr := provider.CleanUp(cleanCtx, cleanupFQDN, cleanupVal); cerr != nil {
				s.log.Warn("acme dns-01 cleanup txt record failed", "fqdn", cleanupFQDN, "err", cerr)
			}
		}()

		if !skipPropagationWait {
			logStep(fmt.Sprintf("waiting for DNS-01 TXT propagation on %s", fqdn))
			if err := waitTXTPropagation(ctx, fqdn, txtVal, 2*time.Minute); err != nil {
				return ACMEIssueResult{}, err
			}
		}

		logStep(fmt.Sprintf("accepting DNS-01 challenge for %s", authz.Identifier.Value))
		if _, err := client.Accept(ctx, dnsChal); err != nil {
			return ACMEIssueResult{}, fmt.Errorf("acme accept challenge: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, authzURL); err != nil {
			return ACMEIssueResult{}, fmt.Errorf("acme wait authorization %s: %w", authz.Identifier.Value, err)
		}
		logStep(fmt.Sprintf("DNS-01 challenge verified for %s", authz.Identifier.Value))
	}

	logStep("waiting for ACME order ready")
	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return ACMEIssueResult{}, fmt.Errorf("acme wait order: %w", err)
	}

	logStep("generating ECDSA P-256 certificate key and CSR")
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ACMEIssueResult{}, fmt.Errorf("generate leaf key: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: domains,
	}, leafKey)
	if err != nil {
		return ACMEIssueResult{}, fmt.Errorf("create csr: %w", err)
	}

	logStep("finalizing ACME order and downloading certificate chain")
	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return ACMEIssueResult{}, fmt.Errorf("acme create order cert: %w", err)
	}
	if len(derChain) == 0 {
		return ACMEIssueResult{}, errors.New("acme returned empty certificate chain")
	}

	var certBuf strings.Builder
	for _, der := range derChain {
		certBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return ACMEIssueResult{}, fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	certPEM := certBuf.String()

	meta, err := ParseAndValidateBundle(certPEM, keyPEM, s.now())
	if err != nil {
		return ACMEIssueResult{}, fmt.Errorf("validate issued certificate: %w", err)
	}

	logStep("certificate issued successfully")
	return ACMEIssueResult{
		CertPEM:       certPEM,
		KeyPEM:        keyPEM,
		Meta:          meta,
		ACMEAccountID: acctID,
	}, nil
}
