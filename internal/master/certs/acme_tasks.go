package certs

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
)

func (s *Service) newTask(kind string, certID int64) *Task {
	now := s.now().Unix()
	id := fmt.Sprintf("cert-%d-%d", now, s.taskSeq.Add(1))
	t := &Task{
		ID:        id,
		Kind:      kind,
		Status:    TaskPending,
		CertID:    certID,
		Logs:      []string{},
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.mu.Lock()
	// 清理已结束超过 1 小时或超过上限的历史任务，防止 s.tasks 无限增长。
	const maxCertTasks = 256
	const taskRetentionSec = 3600
	for k, existing := range s.tasks {
		if (existing.Status == TaskSucceeded || existing.Status == TaskFailed) && now-existing.UpdatedAt > taskRetentionSec {
			delete(s.tasks, k)
		}
	}
	if len(s.tasks) >= maxCertTasks {
		for k, existing := range s.tasks {
			if len(s.tasks) < maxCertTasks/2 {
				break
			}
			if existing.Status == TaskSucceeded || existing.Status == TaskFailed {
				delete(s.tasks, k)
			}
		}
	}
	s.tasks[id] = t
	s.mu.Unlock()
	return t
}

func (s *Service) GetTask(id string) (Task, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[id]
	if !ok {
		return Task{}, false
	}
	cp := *t
	cp.Logs = append([]string(nil), t.Logs...)
	return cp, true
}

func (s *Service) appendTaskLog(id, msg string) {
	s.mu.Lock()
	if t := s.tasks[id]; t != nil {
		t.Logs = append(t.Logs, fmt.Sprintf("[%s] %s", s.now().UTC().Format(time.RFC3339), msg))
		t.UpdatedAt = s.now().Unix()
	}
	s.mu.Unlock()
}

func (s *Service) setTaskState(id string, status TaskStatus, certID int64, errMsg string) {
	s.mu.Lock()
	if t := s.tasks[id]; t != nil {
		t.Status = status
		if certID > 0 {
			t.CertID = certID
		}
		t.Error = errMsg
		t.UpdatedAt = s.now().Unix()
	}
	s.mu.Unlock()
}

// StartACMEIssue 异步发起 ACME 签发任务，立即返回 task_id（同名并发返回 ErrCertBusy）。
func (s *Service) StartACMEIssue(ctx context.Context, name string, domains []string, dnsCredID int64, email string, autoRenew bool, actor, ip string) (Task, error) {
	cred, err := s.store.GetDNSCredential(ctx, dnsCredID)
	if err != nil {
		return Task{}, err
	}
	provider, skipWait, err := s.buildDNSProvider(cred)
	if err != nil {
		return Task{}, err
	}
	acmeCfg, err := s.GetACMEConfig(ctx)
	if err != nil {
		return Task{}, err
	}
	if strings.TrimSpace(email) == "" {
		email = acmeCfg.DefaultEmail
	}

	s.mu.Lock()
	if s.busyNames[name] {
		s.mu.Unlock()
		return Task{}, ErrCertBusy
	}
	s.busyNames[name] = true
	s.mu.Unlock()

	t := s.newTask("issue", 0)
	go func() {
		defer safego.Recover(s.log, "certs.acme_issue", "name", name)
		defer func() {
			s.mu.Lock()
			delete(s.busyNames, name)
			s.mu.Unlock()
		}()
		s.setTaskState(t.ID, TaskRunning, 0, "")
		runCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		res, err := s.issueACME(runCtx, domains, acmeCfg.DirectoryURL, email, provider, skipWait, func(msg string) {
			s.appendTaskLog(t.ID, msg)
		})
		if err != nil {
			s.appendTaskLog(t.ID, "failed: "+err.Error())
			s.setTaskState(t.ID, TaskFailed, 0, err.Error())
			s.log.Error("acme issue failed", "name", name, "err", err)
			_ = s.store.CreateAuditLog(context.Background(), actor, "cert.acme_issue_failed", name, map[string]any{"error": err.Error()}, ip)
			return
		}

		encKey, err := s.EncryptKey([]byte(res.KeyPEM))
		if err != nil {
			s.appendTaskLog(t.ID, "encrypt key failed: "+err.Error())
			s.setTaskState(t.ID, TaskFailed, 0, err.Error())
			s.log.Error("acme issue encrypt key failed", "name", name, "err", err)
			return
		}
		nowUnix := s.now().Unix()
		created, err := s.store.CreateCertificate(runCtx, store.Certificate{
			Name:              name,
			Domains:           res.Meta.Domains,
			Source:            "acme",
			CertPEM:           res.CertPEM,
			KeyPEMEnc:         encKey,
			NotBefore:         res.Meta.NotBefore,
			NotAfter:          res.Meta.NotAfter,
			Issuer:            res.Meta.Issuer,
			FingerprintSHA256: res.Meta.FingerprintSHA256,
			ACMEAccountID:     res.ACMEAccountID,
			DNSCredentialID:   dnsCredID,
			AutoRenew:         autoRenew,
			LastRenewAt:       nowUnix,
			NextRenewAt:       res.Meta.NotAfter - renewBeforeDays*86400,
		})
		if err != nil {
			s.appendTaskLog(t.ID, "save failed: "+err.Error())
			s.setTaskState(t.ID, TaskFailed, 0, err.Error())
			s.log.Error("acme issue save certificate failed", "name", name, "err", err)
			return
		}
		s.setTaskState(t.ID, TaskSucceeded, created.ID, "")
		_ = s.store.CreateAuditLog(context.Background(), actor, "cert.acme_issue", created.Name, map[string]any{
			"cert_id": created.ID,
			"domains": created.Domains,
		}, ip)
	}()

	cp, _ := s.GetTask(t.ID)
	return cp, nil
}

// StartRenew 异步发起证书续期任务，立即返回 task_id（同证书并发返回 ErrCertBusy）。
func (s *Service) StartRenew(ctx context.Context, certID int64, actor, ip string) (Task, error) {
	c, err := s.store.GetCertificate(ctx, certID)
	if err != nil {
		return Task{}, err
	}
	if c.Source != "acme" {
		return Task{}, errors.New("only ACME certificates can be renewed")
	}
	if c.NeedsReentry {
		return Task{}, ErrCertNeedsReentry
	}

	s.mu.Lock()
	if s.busyCerts[certID] {
		s.mu.Unlock()
		return Task{}, ErrCertBusy
	}
	s.busyCerts[certID] = true
	s.mu.Unlock()

	t := s.newTask("renew", certID)
	go func() {
		defer safego.Recover(s.log, "certs.acme_renew", "cert_id", certID)
		defer func() {
			s.mu.Lock()
			delete(s.busyCerts, certID)
			s.mu.Unlock()
		}()
		s.setTaskState(t.ID, TaskRunning, certID, "")
		runCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		if err := s.renewCertSync(runCtx, c, func(msg string) {
			s.appendTaskLog(t.ID, msg)
		}, actor, ip); err != nil {
			s.appendTaskLog(t.ID, "failed: "+err.Error())
			s.setTaskState(t.ID, TaskFailed, certID, err.Error())
			return
		}
		s.setTaskState(t.ID, TaskSucceeded, certID, "")
	}()

	cp, _ := s.GetTask(t.ID)
	return cp, nil
}

func (s *Service) renewCertSync(ctx context.Context, c store.Certificate, logStep func(string), actor, ip string) error {
	var (
		res ACMEIssueResult
		err error
	)
	if s.renewOverride != nil {
		res, err = s.renewOverride(ctx, c)
	} else {
		if c.DNSCredentialID <= 0 {
			err = errors.New("certificate has no associated dns_credential_id")
		} else {
			var cred store.DNSCredential
			cred, err = s.store.GetDNSCredential(ctx, c.DNSCredentialID)
			if err == nil {
				var provider DNSProvider
				var skipWait bool
				provider, skipWait, err = s.buildDNSProvider(cred)
				if err == nil {
					acmeCfg, cfgErr := s.GetACMEConfig(ctx)
					if cfgErr != nil {
						err = cfgErr
					} else {
						dirURL := acmeCfg.DirectoryURL
						email := acmeCfg.DefaultEmail
						if c.ACMEAccountID > 0 {
							if acct, aerr := s.store.GetACMEAccountByID(ctx, c.ACMEAccountID); aerr == nil {
								dirURL = acct.DirectoryURL
								email = acct.Email
							}
						}
						res, err = s.issueACME(ctx, c.Domains, dirURL, email, provider, skipWait, logStep)
					}
				}
			}
		}
	}

	recordFailure := func(failErr error) error {
		failures := c.RenewFailures + 1
		backoff := computeBackoff(failures)
		nextAt := s.now().Add(backoff).Unix()
		if recErr := s.store.RecordCertificateRenewFailure(context.Background(), c.ID, failErr.Error(), nextAt, failures); recErr != nil {
			s.log.Warn("record certificate renew failure failed", "cert_id", c.ID, "name", c.Name, "err", recErr)
		}
		s.log.Error("certificate renew failed", "cert_id", c.ID, "name", c.Name, "failures", failures, "next_renew_at", nextAt, "err", failErr)
		_ = s.store.CreateAuditLog(context.Background(), actor, "cert.renew_failed", c.Name, map[string]any{
			"cert_id":  c.ID,
			"failures": failures,
			"error":    failErr.Error(),
		}, ip)
		alertCtx, alertCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer alertCancel()
		alerts.Emit(alertCtx, alerts.Event{
			Type:     alerts.EventCertRenewFailed,
			Severity: alerts.SeverityCritical,
			Subject: alerts.Subject{
				Kind: "cert",
				ID:   strconv.FormatInt(c.ID, 10),
				Name: c.Name,
			},
			Message: fmt.Sprintf("证书 %s 自动续期失败（第 %d 次）: %s", c.Name, failures, failErr.Error()),
			Fields: map[string]string{
				"failures": strconv.Itoa(failures),
				"error":    failErr.Error(),
			},
		})
		return failErr
	}

	if err != nil {
		return recordFailure(err)
	}

	encKey, err := s.EncryptKey([]byte(res.KeyPEM))
	if err != nil {
		return recordFailure(err)
	}
	nowUnix := s.now().Unix()
	updated, nodeIDs, err := s.store.UpdateCertificateMaterialAndBumpNodes(ctx, store.Certificate{
		ID:                c.ID,
		Domains:           res.Meta.Domains,
		CertPEM:           res.CertPEM,
		KeyPEMEnc:         encKey,
		NotBefore:         res.Meta.NotBefore,
		NotAfter:          res.Meta.NotAfter,
		Issuer:            res.Meta.Issuer,
		FingerprintSHA256: res.Meta.FingerprintSHA256,
		LastRenewAt:       nowUnix,
		NextRenewAt:       res.Meta.NotAfter - renewBeforeDays*86400,
	})
	if err != nil {
		return recordFailure(err)
	}
	s.notifyNodesChanged(nodeIDs)
	_ = s.store.CreateAuditLog(context.Background(), actor, "cert.renew", updated.Name, map[string]any{
		"cert_id":            updated.ID,
		"fingerprint_sha256": updated.FingerprintSHA256,
		"affected_nodes":     nodeIDs,
	}, ip)
	return nil
}

func computeBackoff(failures int) time.Duration {
	if failures <= 1 {
		return minBackoff
	}
	shift := failures - 1
	if shift > 6 {
		shift = 6
	}
	d := minBackoff << shift
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}

// Start 启动自动续期后台调度器：启动 2 分钟后先检查一次，之后每 12 小时检查一次。
func (s *Service) Start(ctx context.Context) {
	go func() {
		initTimer := time.NewTimer(2 * time.Minute)
		defer initTimer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-initTimer.C:
			safego.Run(s.log, "certs.check_renewals", func() {
				done := watchdog.Begin("cert_renew")
				defer done(nil)
				s.CheckRenewals(ctx)
			})
		}

		ticker := time.NewTicker(renewCheckPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				safego.Run(s.log, "certs.check_renewals", func() {
					done := watchdog.Begin("cert_renew")
					defer done(nil)
					s.CheckRenewals(ctx)
				})
			}
		}
	}()
}

// CheckRenewals 扫描所有需要自动续期的证书并同步执行续期（单张证书 5 分钟超时）。
func (s *Service) CheckRenewals(ctx context.Context) {
	certs, err := s.store.ListCertificates(ctx)
	if err != nil {
		s.log.Warn("check renewals list certs failed", "err", err)
		return
	}
	nowUnix := s.now().Unix()
	for _, c := range certs {
		if ctx.Err() != nil {
			return
		}
		if c.Source != "acme" || !c.AutoRenew || c.NeedsReentry {
			continue
		}
		if c.NotAfter-nowUnix > renewBeforeDays*86400 {
			continue
		}
		if c.NextRenewAt > 0 && nowUnix < c.NextRenewAt {
			continue
		}
		s.mu.Lock()
		if s.busyCerts[c.ID] {
			s.mu.Unlock()
			continue
		}
		s.busyCerts[c.ID] = true
		s.mu.Unlock()

		func() {
			defer func() {
				s.mu.Lock()
				delete(s.busyCerts, c.ID)
				s.mu.Unlock()
			}()
			certCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			_ = s.renewCertSync(certCtx, c, func(string) {}, "system", "")
		}()
	}
}
