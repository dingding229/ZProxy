package certs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"zproxy/internal/platform/db"
	"zproxy/internal/wire"
)

func extractCertIDFromSettings(protocol, settingsJSON string) int64 {
	if settingsJSON == "" {
		return 0
	}
	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		var m struct {
			Security struct {
				CertID int64 `json:"cert_id"`
			} `json:"security"`
		}
		if json.Unmarshal([]byte(settingsJSON), &m) == nil && m.Security.CertID > 0 {
			return m.Security.CertID
		}
	case wire.ProtoAnyTLS, wire.ProtoHysteria2:
		var m struct {
			CertID int64 `json:"cert_id"`
		}
		if json.Unmarshal([]byte(settingsJSON), &m) == nil && m.CertID > 0 {
			return m.CertID
		}
	}
	return 0
}

// ---------- DNS Credentials ----------

func (s *Repository) CreateDNSCredential(ctx context.Context, c DNSCredential) (DNSCredential, error) {
	now := s.Now()
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO dns_credentials (name, provider, token_enc, zone_hint, needs_reentry, created_at)
		 VALUES (?, ?, ?, ?, 0, ?)`,
		c.Name, c.Provider, c.TokenEnc, c.ZoneHint, now,
	)
	if err != nil {
		if db.IsUniqueErr(err) {
			return DNSCredential{}, fmt.Errorf("store: create dns credential %q: %w", c.Name, db.ErrConflict)
		}
		return DNSCredential{}, fmt.Errorf("store: create dns credential %q: %w", c.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return DNSCredential{}, fmt.Errorf("store: create dns credential id: %w", err)
	}
	return s.GetDNSCredential(ctx, id)
}

func (s *Repository) GetDNSCredential(ctx context.Context, id int64) (DNSCredential, error) {
	var c DNSCredential
	var needs int
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, name, provider, token_enc, zone_hint, needs_reentry, created_at
		   FROM dns_credentials WHERE id = ?`,
		id,
	).Scan(&c.ID, &c.Name, &c.Provider, &c.TokenEnc, &c.ZoneHint, &needs, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSCredential{}, db.ErrNotFound
	}
	if err != nil {
		return DNSCredential{}, fmt.Errorf("store: get dns credential %d: %w", id, err)
	}
	c.NeedsReentry = needs != 0
	return c, nil
}

func (s *Repository) ListDNSCredentials(ctx context.Context) ([]DNSCredential, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, name, provider, token_enc, zone_hint, needs_reentry, created_at
		   FROM dns_credentials ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list dns credentials: %w", err)
	}
	defer rows.Close()
	out := make([]DNSCredential, 0)
	for rows.Next() {
		var c DNSCredential
		var needs int
		if err := rows.Scan(&c.ID, &c.Name, &c.Provider, &c.TokenEnc, &c.ZoneHint, &needs, &c.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan dns credential: %w", err)
		}
		c.NeedsReentry = needs != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Repository) UpdateDNSCredential(ctx context.Context, id int64, name, tokenEnc, zoneHint string, clearNeedsReentry bool) (DNSCredential, error) {
	var (
		res sql.Result
		err error
	)
	if clearNeedsReentry {
		res, err = s.DB.ExecContext(ctx,
			`UPDATE dns_credentials SET name = ?, token_enc = ?, zone_hint = ?, needs_reentry = 0 WHERE id = ?`,
			name, tokenEnc, zoneHint, id,
		)
	} else {
		res, err = s.DB.ExecContext(ctx,
			`UPDATE dns_credentials SET name = ?, token_enc = ?, zone_hint = ? WHERE id = ?`,
			name, tokenEnc, zoneHint, id,
		)
	}
	if err != nil {
		if db.IsUniqueErr(err) {
			return DNSCredential{}, fmt.Errorf("store: update dns credential %d: %w", id, db.ErrConflict)
		}
		return DNSCredential{}, fmt.Errorf("store: update dns credential %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return DNSCredential{}, db.ErrNotFound
	}
	return s.GetDNSCredential(ctx, id)
}

func (s *Repository) DeleteDNSCredential(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM dns_credentials WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete dns credential %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return db.ErrNotFound
	}
	return nil
}

func (s *Repository) MarkDNSCredentialNeedsReentry(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE dns_credentials SET needs_reentry = 1 WHERE id = ?`, id)
	return err
}

// ---------- ACME Accounts ----------

func (s *Repository) GetACMEAccount(ctx context.Context, directoryURL, email string) (ACMEAccount, error) {
	var a ACMEAccount
	var needs int
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, directory_url, email, key_pem_enc, kid, needs_reentry, created_at
		   FROM acme_accounts WHERE directory_url = ? AND email = ?`,
		directoryURL, email,
	).Scan(&a.ID, &a.DirectoryURL, &a.Email, &a.KeyPEMEnc, &a.KID, &needs, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ACMEAccount{}, db.ErrNotFound
	}
	if err != nil {
		return ACMEAccount{}, fmt.Errorf("store: get acme account: %w", err)
	}
	a.NeedsReentry = needs != 0
	return a, nil
}

func (s *Repository) GetACMEAccountByID(ctx context.Context, id int64) (ACMEAccount, error) {
	var a ACMEAccount
	var needs int
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, directory_url, email, key_pem_enc, kid, needs_reentry, created_at
		   FROM acme_accounts WHERE id = ?`,
		id,
	).Scan(&a.ID, &a.DirectoryURL, &a.Email, &a.KeyPEMEnc, &a.KID, &needs, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ACMEAccount{}, db.ErrNotFound
	}
	if err != nil {
		return ACMEAccount{}, fmt.Errorf("store: get acme account %d: %w", id, err)
	}
	a.NeedsReentry = needs != 0
	return a, nil
}

func (s *Repository) UpsertACMEAccount(ctx context.Context, a ACMEAccount) (ACMEAccount, error) {
	now := s.Now()
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO acme_accounts (directory_url, email, key_pem_enc, kid, needs_reentry, created_at)
		 VALUES (?, ?, ?, ?, 0, ?)
		 ON CONFLICT(directory_url, email) DO UPDATE SET key_pem_enc = excluded.key_pem_enc, kid = excluded.kid, needs_reentry = 0`,
		a.DirectoryURL, a.Email, a.KeyPEMEnc, a.KID, now,
	)
	if err != nil {
		return ACMEAccount{}, fmt.Errorf("store: upsert acme account: %w", err)
	}
	return s.GetACMEAccount(ctx, a.DirectoryURL, a.Email)
}

func (s *Repository) ListACMEAccounts(ctx context.Context) ([]ACMEAccount, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, directory_url, email, key_pem_enc, kid, needs_reentry, created_at
		   FROM acme_accounts ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list acme accounts: %w", err)
	}
	defer rows.Close()
	out := make([]ACMEAccount, 0)
	for rows.Next() {
		var a ACMEAccount
		var needs int
		if err := rows.Scan(&a.ID, &a.DirectoryURL, &a.Email, &a.KeyPEMEnc, &a.KID, &needs, &a.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan acme account: %w", err)
		}
		a.NeedsReentry = needs != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Repository) MarkACMEAccountNeedsReentry(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE acme_accounts SET needs_reentry = 1 WHERE id = ?`, id)
	return err
}

// ---------- Certificates ----------

const certColumns = `c.id, c.name, c.domains, c.source, c.cert_pem, c.key_pem_enc,
	c.not_before, c.not_after, c.issuer, c.fingerprint_sha256,
	c.acme_account_id, c.dns_credential_id, c.auto_renew,
	c.last_renew_at, c.last_renew_error, c.next_renew_at, c.renew_failures, c.needs_reentry,
	c.created_at, c.updated_at`

func scanCertificate(scan func(dest ...any) error) (Certificate, error) {
	var c Certificate
	var domainsJSON string
	var acmeAccID, dnsCredID sql.NullInt64
	var autoRenew, needsReentry int
	if err := scan(
		&c.ID, &c.Name, &domainsJSON, &c.Source, &c.CertPEM, &c.KeyPEMEnc,
		&c.NotBefore, &c.NotAfter, &c.Issuer, &c.FingerprintSHA256,
		&acmeAccID, &dnsCredID, &autoRenew,
		&c.LastRenewAt, &c.LastRenewError, &c.NextRenewAt, &c.RenewFailures, &needsReentry,
		&c.CreatedAt, &c.UpdatedAt,
	); err != nil {
		return Certificate{}, err
	}
	_ = json.Unmarshal([]byte(domainsJSON), &c.Domains)
	if c.Domains == nil {
		c.Domains = []string{}
	}
	if acmeAccID.Valid {
		c.ACMEAccountID = acmeAccID.Int64
	}
	if dnsCredID.Valid {
		c.DNSCredentialID = dnsCredID.Int64
	}
	c.AutoRenew = autoRenew != 0
	c.NeedsReentry = needsReentry != 0
	return c, nil
}

func (s *Repository) CreateCertificate(ctx context.Context, c Certificate) (Certificate, error) {
	now := s.Now()
	domainsBytes, _ := json.Marshal(c.Domains)
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO certificates (
			name, domains, source, cert_pem, key_pem_enc,
			not_before, not_after, issuer, fingerprint_sha256,
			acme_account_id, dns_credential_id, auto_renew,
			last_renew_at, last_renew_error, next_renew_at, renew_failures, needs_reentry,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		c.Name, string(domainsBytes), c.Source, c.CertPEM, c.KeyPEMEnc,
		c.NotBefore, c.NotAfter, c.Issuer, c.FingerprintSHA256,
		nullableID(c.ACMEAccountID), nullableID(c.DNSCredentialID), db.BoolToInt(c.AutoRenew),
		c.LastRenewAt, c.LastRenewError, c.NextRenewAt, c.RenewFailures,
		now, now,
	)
	if err != nil {
		if db.IsUniqueErr(err) {
			return Certificate{}, fmt.Errorf("store: create certificate %q: %w", c.Name, db.ErrConflict)
		}
		return Certificate{}, fmt.Errorf("store: create certificate %q: %w", c.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Certificate{}, fmt.Errorf("store: create certificate id: %w", err)
	}
	return s.GetCertificate(ctx, id)
}

func (s *Repository) GetCertificate(ctx context.Context, id int64) (Certificate, error) {
	c, err := scanCertificate(s.DB.QueryRowContext(ctx,
		`SELECT `+certColumns+` FROM certificates c WHERE c.id = ?`, id,
	).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Certificate{}, db.ErrNotFound
	}
	if err != nil {
		return Certificate{}, fmt.Errorf("store: get certificate %d: %w", id, err)
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(1) FROM inbounds WHERE cert_id = ?`, id).Scan(&c.InUseCount); err != nil {
		return Certificate{}, fmt.Errorf("store: count certificate %d refs: %w", id, err)
	}
	return c, nil
}

func (s *Repository) ListCertificates(ctx context.Context) ([]Certificate, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+certColumns+`, (SELECT COUNT(1) FROM inbounds i WHERE i.cert_id = c.id) AS in_use_count
		   FROM certificates c
		  ORDER BY c.id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list certificates: %w", err)
	}
	defer rows.Close()
	out := make([]Certificate, 0)
	for rows.Next() {
		var inUse int
		c, err := scanCertificate(func(dest ...any) error {
			dest = append(dest, &inUse)
			return rows.Scan(dest...)
		})
		if err != nil {
			return nil, fmt.Errorf("store: scan certificate: %w", err)
		}
		c.InUseCount = inUse
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Repository) UpdateCertificateMeta(ctx context.Context, id int64, name string, autoRenew bool) (Certificate, error) {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE certificates SET name = ?, auto_renew = ?, updated_at = ? WHERE id = ?`,
		name, db.BoolToInt(autoRenew), s.Now(), id,
	)
	if err != nil {
		if db.IsUniqueErr(err) {
			return Certificate{}, fmt.Errorf("store: update certificate %d: %w", id, db.ErrConflict)
		}
		return Certificate{}, fmt.Errorf("store: update certificate %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Certificate{}, db.ErrNotFound
	}
	return s.GetCertificate(ctx, id)
}

// UpdateCertificateMaterialAndBumpNodes 在单个事务里更新证书内容并递增所有引用它的入站所在节点的 revision，
// 返回受影响的节点 ID 列表以便调用方通知 Hub 重新下发配置。
func (s *Repository) UpdateCertificateMaterialAndBumpNodes(ctx context.Context, c Certificate) (Certificate, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Certificate{}, nil, fmt.Errorf("store: begin update cert material: %w", err)
	}
	defer tx.Rollback()

	now := s.Now()
	domainsBytes, _ := json.Marshal(c.Domains)
	res, err := tx.ExecContext(ctx,
		`UPDATE certificates
		    SET domains = ?, cert_pem = ?, key_pem_enc = ?,
		        not_before = ?, not_after = ?, issuer = ?, fingerprint_sha256 = ?,
		        last_renew_at = ?, last_renew_error = '', next_renew_at = ?, renew_failures = 0,
		        needs_reentry = 0, updated_at = ?
		  WHERE id = ?`,
		string(domainsBytes), c.CertPEM, c.KeyPEMEnc,
		c.NotBefore, c.NotAfter, c.Issuer, c.FingerprintSHA256,
		c.LastRenewAt, c.NextRenewAt, now, c.ID,
	)
	if err != nil {
		return Certificate{}, nil, fmt.Errorf("store: update cert material %d: %w", c.ID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Certificate{}, nil, db.ErrNotFound
	}

	// 查出所有引用该证书的入站所在节点并递增 revision
	rows, err := tx.QueryContext(ctx,
		`SELECT DISTINCT node_id FROM inbounds WHERE cert_id = ? ORDER BY node_id ASC`,
		c.ID,
	)
	if err != nil {
		return Certificate{}, nil, fmt.Errorf("store: query nodes for cert %d: %w", c.ID, err)
	}
	var nodeIDs []int64
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			rows.Close()
			return Certificate{}, nil, fmt.Errorf("store: scan node id for cert: %w", err)
		}
		nodeIDs = append(nodeIDs, nid)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return Certificate{}, nil, err
	}
	rows.Close()

	for _, nid := range nodeIDs {
		if err := s.BumpRevision(ctx, tx, nid, now); err != nil {
			return Certificate{}, nil, fmt.Errorf("store: bump revision for node %d: %w", nid, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return Certificate{}, nil, fmt.Errorf("store: commit update cert material: %w", err)
	}
	updated, err := s.GetCertificate(ctx, c.ID)
	return updated, nodeIDs, err
}

func (s *Repository) RecordCertificateRenewFailure(ctx context.Context, id int64, errMsg string, nextRenewAt int64, failures int) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE certificates
		    SET last_renew_error = ?, next_renew_at = ?, renew_failures = ?, updated_at = ?
		  WHERE id = ?`,
		errMsg, nextRenewAt, failures, s.Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: record cert renew failure %d: %w", id, err)
	}
	return nil
}

func (s *Repository) MarkCertificateNeedsReentry(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE certificates SET needs_reentry = 1, updated_at = ? WHERE id = ?`, s.Now(), id)
	return err
}

func (s *Repository) ListInboundsByCertID(ctx context.Context, certID int64) ([]CertInboundRef, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT i.id, i.node_id, n.name, i.tag, i.protocol, i.port
		   FROM inbounds i
		   JOIN nodes n ON n.id = i.node_id
		  WHERE i.cert_id = ?
		  ORDER BY n.id ASC, i.id ASC`,
		certID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list inbounds for cert %d: %w", certID, err)
	}
	defer rows.Close()
	out := make([]CertInboundRef, 0)
	for rows.Next() {
		var r CertInboundRef
		if err := rows.Scan(&r.InboundID, &r.NodeID, &r.NodeName, &r.Tag, &r.Protocol, &r.Port); err != nil {
			return nil, fmt.Errorf("store: scan cert inbound ref: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Repository) DeleteCertificate(ctx context.Context, id int64) ([]CertInboundRef, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin delete certificate %d: %w", id, err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx,
		`SELECT i.id, i.node_id, n.name, i.tag, i.protocol, i.port
		   FROM inbounds i
		   JOIN nodes n ON n.id = i.node_id
		  WHERE i.cert_id = ?
		  ORDER BY i.node_id ASC, i.id ASC`,
		id,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list inbounds by cert %d: %w", id, err)
	}
	var refs []CertInboundRef
	for rows.Next() {
		var r CertInboundRef
		if err := rows.Scan(&r.InboundID, &r.NodeID, &r.NodeName, &r.Tag, &r.Protocol, &r.Port); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan inbound cert ref: %w", err)
		}
		refs = append(refs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(refs) > 0 {
		return refs, ErrCertInUse
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("store: delete certificate %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, db.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit delete certificate %d: %w", id, err)
	}
	return nil, nil
}

func nullableID(id int64) sql.NullInt64 {
	if id <= 0 {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: id, Valid: true}
}

// ListCertificatesByIDs 批量按 ID 查询证书（复用 certColumns 与 scanCertificate），避免 N+1。
func (s *Repository) ListCertificatesByIDs(ctx context.Context, ids []int64) (map[int64]Certificate, error) {
	out := make(map[int64]Certificate)
	if len(ids) == 0 {
		return out, nil
	}
	seen := make(map[int64]bool, len(ids))
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	if len(placeholders) == 0 {
		return out, nil
	}
	query := `SELECT ` + certColumns + `
	            FROM certificates c
	           WHERE c.id IN (` + strings.Join(placeholders, ",") + `)`
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list certificates by ids: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		c, err := scanCertificate(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan certificate for sub: %w", err)
		}
		out[c.ID] = c
	}
	return out, rows.Err()
}
