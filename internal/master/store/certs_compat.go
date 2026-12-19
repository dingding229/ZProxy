package store

import (
	"context"
	"database/sql"

	"zproxy/internal/master/mod/certs"
)

func (s *Store) CertsRepository() *certs.Repository {
	if s == nil {
		return nil
	}
	return &certs.Repository{Database: s.Database, Now: func() int64 { return Now() }, Audit: s.CreateAuditLog,
		BumpRevision: func(ctx context.Context, tx *sql.Tx, nid, now int64) error {
			_, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid)
			return err
		}}
}

// Deprecated: 使用 mod/certs。
type DNSCredential = certs.DNSCredential

// Deprecated: 使用 mod/certs。
type ACMEAccount = certs.ACMEAccount

// Deprecated: 使用 mod/certs。
type Certificate = certs.Certificate

// Deprecated: 使用 mod/certs。
type CertInboundRef = certs.CertInboundRef

// Deprecated: 使用 mod/certs。
func ExtractCertIDFromSettings(protocol, settingsJSON string) int64 {
	return certs.ExtractCertIDFromSettings(protocol, settingsJSON)
}

// Deprecated: 使用 mod/certs。
func (s *Store) CreateDNSCredential(ctx context.Context, c DNSCredential) (DNSCredential, error) {
	return s.CertsRepository().CreateDNSCredential(ctx, c)
}

// Deprecated: 使用 mod/certs。
func (s *Store) GetDNSCredential(ctx context.Context, id int64) (DNSCredential, error) {
	return s.CertsRepository().GetDNSCredential(ctx, id)
}

// Deprecated: 使用 mod/certs。
func (s *Store) ListDNSCredentials(ctx context.Context) ([]DNSCredential, error) {
	return s.CertsRepository().ListDNSCredentials(ctx)
}

// Deprecated: 使用 mod/certs。
func (s *Store) UpdateDNSCredential(ctx context.Context, id int64, name, tokenEnc, zoneHint string, clearNeedsReentry bool) (DNSCredential, error) {
	return s.CertsRepository().UpdateDNSCredential(ctx, id, name, tokenEnc, zoneHint, clearNeedsReentry)
}

// Deprecated: 使用 mod/certs。
func (s *Store) DeleteDNSCredential(ctx context.Context, id int64) error {
	return s.CertsRepository().DeleteDNSCredential(ctx, id)
}

// Deprecated: 使用 mod/certs。
func (s *Store) MarkDNSCredentialNeedsReentry(ctx context.Context, id int64) error {
	return s.CertsRepository().MarkDNSCredentialNeedsReentry(ctx, id)
}

// Deprecated: 使用 mod/certs。
func (s *Store) GetACMEAccount(ctx context.Context, directoryURL, email string) (ACMEAccount, error) {
	return s.CertsRepository().GetACMEAccount(ctx, directoryURL, email)
}

// Deprecated: 使用 mod/certs。
func (s *Store) GetACMEAccountByID(ctx context.Context, id int64) (ACMEAccount, error) {
	return s.CertsRepository().GetACMEAccountByID(ctx, id)
}

// Deprecated: 使用 mod/certs。
func (s *Store) UpsertACMEAccount(ctx context.Context, a ACMEAccount) (ACMEAccount, error) {
	return s.CertsRepository().UpsertACMEAccount(ctx, a)
}

// Deprecated: 使用 mod/certs。
func (s *Store) ListACMEAccounts(ctx context.Context) ([]ACMEAccount, error) {
	return s.CertsRepository().ListACMEAccounts(ctx)
}

// Deprecated: 使用 mod/certs。
func (s *Store) MarkACMEAccountNeedsReentry(ctx context.Context, id int64) error {
	return s.CertsRepository().MarkACMEAccountNeedsReentry(ctx, id)
}

// Deprecated: 使用 mod/certs。
func (s *Store) CreateCertificate(ctx context.Context, c Certificate) (Certificate, error) {
	return s.CertsRepository().CreateCertificate(ctx, c)
}

// Deprecated: 使用 mod/certs。
func (s *Store) GetCertificate(ctx context.Context, id int64) (Certificate, error) {
	return s.CertsRepository().GetCertificate(ctx, id)
}

// Deprecated: 使用 mod/certs。
func (s *Store) ListCertificates(ctx context.Context) ([]Certificate, error) {
	return s.CertsRepository().ListCertificates(ctx)
}

// Deprecated: 使用 mod/certs。
func (s *Store) UpdateCertificateMeta(ctx context.Context, id int64, name string, autoRenew bool) (Certificate, error) {
	return s.CertsRepository().UpdateCertificateMeta(ctx, id, name, autoRenew)
}

// Deprecated: 使用 mod/certs。
func (s *Store) UpdateCertificateMaterialAndBumpNodes(ctx context.Context, c Certificate) (Certificate, []int64, error) {
	return s.CertsRepository().UpdateCertificateMaterialAndBumpNodes(ctx, c)
}

// Deprecated: 使用 mod/certs。
func (s *Store) RecordCertificateRenewFailure(ctx context.Context, id int64, errMsg string, nextRenewAt int64, failures int) error {
	return s.CertsRepository().RecordCertificateRenewFailure(ctx, id, errMsg, nextRenewAt, failures)
}

// Deprecated: 使用 mod/certs。
func (s *Store) MarkCertificateNeedsReentry(ctx context.Context, id int64) error {
	return s.CertsRepository().MarkCertificateNeedsReentry(ctx, id)
}

// Deprecated: 使用 mod/certs。
func (s *Store) ListInboundsByCertID(ctx context.Context, certID int64) ([]CertInboundRef, error) {
	return s.CertsRepository().ListInboundsByCertID(ctx, certID)
}

// Deprecated: 使用 mod/certs。
func (s *Store) DeleteCertificate(ctx context.Context, id int64) ([]CertInboundRef, error) {
	return s.CertsRepository().DeleteCertificate(ctx, id)
}

// Deprecated: 使用 mod/certs。
var (
	ErrInvalidTLSDomain = certs.ErrInvalidTLSDomain
)

// Deprecated: 使用 mod/certs。
func NormalizeTLSDomain(raw string) string { return certs.NormalizeTLSDomain(raw) }

// Deprecated: 使用 mod/certs。
func IsValidTLSDomain(raw string) bool { return certs.IsValidTLSDomain(raw) }

// Deprecated: 使用 mod/certs。
func NormalizeAndValidateTLSDomain(raw string) (string, error) {
	return certs.NormalizeAndValidateTLSDomain(raw)
}

// Deprecated: 使用 mod/certs。
func CertCoversDomain(certDomains []string, target string) bool {
	return certs.CertCoversDomain(certDomains, target)
}

// Deprecated: 使用 mod/certs。
func ExtractCertDomainsFromPEM(certPEM string) []string {
	return certs.ExtractCertDomainsFromPEM(certPEM)
}

// Deprecated: 使用 mod/certs。
func ExtractTLSServerNameFromSettings(protocol, settingsJSON string) string {
	return certs.ExtractTLSServerNameFromSettings(protocol, settingsJSON)
}

// Deprecated: 使用 mod/certs。
func (s *Store) ListCertificatesByIDs(ctx context.Context, ids []int64) (map[int64]Certificate, error) {
	return s.CertsRepository().ListCertificatesByIDs(ctx, ids)
}
