package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/safego"
)

const (
	defaultMaxRetries     = 3
	defaultRetryBaseDelay = 1 * time.Second
	defaultHTTPTimeout    = 10 * time.Second
	maxLastSentEntries    = 8192
	maxProbeFailEntries   = 4096
	maxLoginFailEntries   = 4096
	lastSentMaxAgeSec     = 7 * 24 * 3600
)

func newService(st *Repository, reader MonitorReader, codec SecretCodec, dataDir string, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	s := &Service{
		store:             st,
		reader:            reader,
		codec:             codec,
		dataDir:           dataDir,
		log:               log,
		now:               time.Now,
		httpClient:        newSafeAlertHTTPClient(defaultHTTPTimeout),
		retryBaseDelay:    defaultRetryBaseDelay,
		maxRetries:        defaultMaxRetries,
		ruleCache:         make(map[string]RuleView),
		lastSent:          make(map[string]int64),
		offlineSince:      make(map[int64]int64),
		alertedOffline:    make(map[int64]bool),
		seenOnline:        make(map[int64]bool),
		probeFailCounts:   make(map[string]int),
		loginFailAttempts: make(map[[32]byte][]int64),
		baseCtx:           baseCtx,
		baseCancel:        baseCancel,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) SetIsNodeOnline(fn func(nodeID int64) bool) {
	s.monMu.Lock()
	s.isNodeOnline = fn
	s.monMu.Unlock()
}

// Wait 等待所有异步发送协程结束（供测试与优雅退出使用）。
func (s *Service) Wait() {
	s.wg.Wait()
}

// Stop 取消正在等待退避重试的发送任务并等待所有监控与发送协程退出。
func (s *Service) Stop() {
	if s.baseCancel != nil {
		s.baseCancel()
	}
	// 先等待监控协程退出，避免监控协程在退出前再次调用 Emit -> s.wg.Add(1) 与 s.wg.Wait() 竞态。
	s.monWg.Wait()
	s.wg.Wait()
}

// ---------- 凭据加解密 ----------

func (s *Service) getAlertKey() ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if len(s.alertKey) > 0 {
		return s.alertKey, nil
	}
	mk := s.masterKey
	if len(mk) == 0 {
		var err error
		mk, err = s.codec.LoadOrCreateSecretKey(s.dataDir)
		if err != nil {
			return nil, err
		}
		s.masterKey = mk
	}
	s.alertKey = s.codec.DeriveSubKey(mk, AlertKeyPurpose)
	return s.alertKey, nil
}

func (s *Service) ReloadKeyCache() {
	s.keyMu.Lock()
	s.alertKey = nil
	if !s.masterKeyPinned {
		s.masterKey = nil
	}
	s.keyMu.Unlock()
	s.InvalidateRuleCache()
}

// InvalidateRuleCache 清空内存中的告警规则缓存并递增版本号（规则变更或数据库恢复后调用）。
func (s *Service) InvalidateRuleCache() {
	s.ruleMu.Lock()
	s.ruleGen++
	clear(s.ruleCache)
	s.ruleCacheLoaded = false
	s.ruleMu.Unlock()
}

func (s *Service) encryptSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	k, err := s.getAlertKey()
	if err != nil {
		return "", err
	}
	return s.codec.EncryptSecret(k, []byte(plain))
}

func (s *Service) decryptSecret(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	k, err := s.getAlertKey()
	if err != nil {
		return "", err
	}
	b, err := s.codec.DecryptSecret(k, encoded)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// HandleKeyMismatch 接入密钥指纹不匹配钩子：将无法解密凭据的渠道标记为 needs_reentry。
func (s *Service) HandleKeyMismatch(ctx context.Context) error {
	s.ReloadKeyCache()
	channels, err := s.store.ListAlertChannels(ctx)
	if err != nil {
		return err
	}
	for _, ch := range channels {
		if ch.SecretEnc == "" {
			continue
		}
		if _, derr := s.decryptSecret(ch.SecretEnc); derr != nil {
			if merr := s.store.MarkAlertChannelNeedsReentry(ctx, ch.ID); merr != nil {
				s.log.Warn("mark alert channel needs_reentry failed", "channel_id", ch.ID, "err", merr)
			}
		}
	}
	return nil
}

// ---------- 渠道 CRUD ----------
// ---------- 事件分发、去重与重试 ----------

func (s *Service) Emit(ctx context.Context, ev Event) {
	if s == nil || s.store == nil || ev.Type == "" {
		return
	}
	sp, ok := LookupEventSpec(ev.Type)
	if !ok {
		s.log.Warn("alerts: ignoring unknown event type", "type", ev.Type)
		return
	}
	if ev.Severity == "" {
		ev.Severity = SeverityInfo
	}
	if sp.IsRecovery {
		ev.IsRecovery = true
	}

	rule, err := s.GetRule(ctx, ev.Type)
	if err != nil {
		s.log.Warn("alerts: load rule failed", "type", ev.Type, "err", err)
		return
	}
	if !rule.Enabled {
		return
	}

	dedupKey := strings.TrimSpace(ev.DedupKey)
	if dedupKey == "" {
		dedupKey = fmt.Sprintf("%s:%s:%s", ev.Type, ev.Subject.Kind, ev.Subject.ID)
	}

	channels, err := s.selectTargetChannels(ctx, rule.ChannelIDs)
	if err != nil {
		s.log.Warn("alerts: select target channels failed", "type", ev.Type, "err", err)
		return
	}
	if len(channels) == 0 {
		return
	}

	nowUnix := s.now().Unix()
	if !ev.IsRecovery && isOncePerKeyAlert(ev.Type) {
		if sent, derr := s.store.HasSentAlertDelivery(ctx, dedupKey); derr != nil {
			s.log.Warn("alerts: check sent delivery failed", "type", ev.Type, "dedup_key", dedupKey, "err", derr)
		} else if sent {
			return
		}
	}

	s.dedupMu.Lock()
	if ev.IsRecovery {
		// 恢复消息总是发送，并清除对应离线/告警冷却键
		if ev.Type == EventNodeRecovered {
			delete(s.lastSent, fmt.Sprintf("%s:%s:%s", EventNodeOffline, ev.Subject.Kind, ev.Subject.ID))
		}
	} else if rule.CooldownMinutes > 0 {
		if last, exists := s.lastSent[dedupKey]; exists && nowUnix-last < int64(rule.CooldownMinutes)*60 {
			s.dedupMu.Unlock()
			return
		}
		if len(s.lastSent) >= maxLastSentEntries {
			cutoff := nowUnix - lastSentMaxAgeSec
			for k, ts := range s.lastSent {
				if ts < cutoff {
					delete(s.lastSent, k)
				}
			}
			if len(s.lastSent) >= maxLastSentEntries {
				target := maxLastSentEntries / 2
				for k := range s.lastSent {
					if len(s.lastSent) <= target {
						break
					}
					delete(s.lastSent, k)
				}
			}
		}
		s.lastSent[dedupKey] = nowUnix
	}
	s.dedupMu.Unlock()

	for _, ch := range channels {
		ch := ch
		if s.syncDispatch {
			s.deliverWithRetry(s.baseCtx, ch, ev, dedupKey, nowUnix, s.maxRetries)
		} else {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer safego.Recover(s.log, "alerts.deliver", "type", ev.Type, "channel_id", ch.ID)
				s.deliverWithRetry(s.baseCtx, ch, ev, dedupKey, nowUnix, s.maxRetries)
			}()
		}
	}
}

func isOncePerKeyAlert(eventType string) bool {
	switch eventType {
	case EventUserTraffic, EventNodeQuota, EventCertExpiring, EventUserExpiring, EventUserExpired:
		return true
	default:
		return false
	}
}

func (s *Service) selectTargetChannels(ctx context.Context, ruleChannelIDs []int64) ([]AlertChannel, error) {
	all, err := s.store.ListAlertChannels(ctx)
	if err != nil {
		return nil, err
	}
	var allowed map[int64]bool
	if len(ruleChannelIDs) > 0 {
		allowed = make(map[int64]bool, len(ruleChannelIDs))
		for _, id := range ruleChannelIDs {
			allowed[id] = true
		}
	}
	out := make([]AlertChannel, 0, len(all))
	for _, ch := range all {
		if !ch.Enabled || ch.NeedsReentry {
			continue
		}
		if allowed != nil && !allowed[ch.ID] {
			continue
		}
		out = append(out, ch)
	}
	return out, nil
}

// TestChannel 向指定渠道发送一条测试消息（同步执行、不重试、不受冷却期限制），并写入发送历史。
func (s *Service) TestChannel(ctx context.Context, channelID int64) (TestResult, error) {
	ch, err := s.store.GetAlertChannel(ctx, channelID)
	if err != nil {
		return TestResult{}, err
	}
	if ch.NeedsReentry {
		return TestResult{}, ErrChannelNeedsReentry
	}
	ev := Event{
		Type:     "test",
		Severity: SeverityInfo,
		Subject: Subject{
			Kind: "channel",
			ID:   strconv.FormatInt(ch.ID, 10),
			Name: ch.Name,
		},
		Message: "这是一条来自 ZProxy 的测试通知消息。",
		Fields: map[string]string{
			"channel_type": ch.Type,
		},
	}
	nowUnix := s.now().Unix()
	status, attempts, errMsg := s.deliverWithRetry(ctx, ch, ev, "", nowUnix, 0)
	return TestResult{
		OK:       status == AlertDeliverySent,
		Status:   status,
		Attempts: attempts,
		Error:    errMsg,
	}, nil
}

func (s *Service) deliverWithRetry(ctx context.Context, ch AlertChannel, ev Event, dedupKey string, ts int64, maxRetries int) (status string, attempts int, errMsg string) {
	payload := WebhookPayload{
		Event:      ev.Type,
		Severity:   ev.Severity,
		IsRecovery: ev.IsRecovery,
		Subject:    ev.Subject,
		Message:    ev.Message,
		Fields:     ev.Fields,
		Timestamp:  ts,
	}
	payloadBytes, _ := json.Marshal(payload)

	var secret string
	if ch.SecretEnc != "" {
		dec, err := s.decryptSecret(ch.SecretEnc)
		if err != nil {
			s.log.Warn("decrypt alert channel secret failed", "channel_id", ch.ID, "name", ch.Name, "err", err)
			errMsg = "decrypt channel secret failed"
			s.recordDelivery(ch, ev, payloadBytes, dedupKey, AlertDeliveryFailed, 1, errMsg, ts)
			return AlertDeliveryFailed, 1, errMsg
		}
		secret = dec
	}

	var sendErr error
	sentChats := make(map[string]bool)
	totalAttempts := maxRetries + 1
retryLoop:
	for attempt := 1; attempt <= totalAttempts; attempt++ {
		if ctx.Err() != nil {
			sendErr = ctx.Err()
			break retryLoop
		}
		attempts = attempt
		reqCtx, cancel := context.WithTimeout(ctx, defaultHTTPTimeout)
		sendErr = s.deliverOnce(reqCtx, ch, secret, ev, payloadBytes, ts, sentChats)
		cancel()
		if sendErr == nil {
			s.recordDelivery(ch, ev, payloadBytes, dedupKey, AlertDeliverySent, attempts, "", ts)
			return AlertDeliverySent, attempts, ""
		}
		if attempt < totalAttempts && s.retryBaseDelay > 0 {
			backoff := s.retryBaseDelay << uint(attempt-1)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				sendErr = ctx.Err()
				break retryLoop
			case <-timer.C:
			}
		}
	}

	errMsg = sanitizeError(sendErr, secret)
	s.log.Warn("alerts: delivery failed",
		"event", ev.Type,
		"channel_id", ch.ID,
		"channel_name", ch.Name,
		"channel_type", ch.Type,
		"attempts", attempts,
		"err", errMsg,
	)
	s.recordDelivery(ch, ev, payloadBytes, dedupKey, AlertDeliveryFailed, attempts, errMsg, ts)
	return AlertDeliveryFailed, attempts, errMsg
}

func (s *Service) deliverOnce(ctx context.Context, ch AlertChannel, secret string, ev Event, payloadBytes []byte, ts int64, sentChats map[string]bool) error {
	switch ch.Type {
	case AlertChannelWebhook:
		var cfg WebhookConfig
		if err := json.Unmarshal(ch.ConfigJSON, &cfg); err != nil {
			return fmt.Errorf("parse webhook config: %w", err)
		}
		return s.sendWebhook(ctx, cfg, secret, payloadBytes)
	case AlertChannelTelegram:
		var cfg TelegramConfig
		if err := json.Unmarshal(ch.ConfigJSON, &cfg); err != nil {
			return fmt.Errorf("parse telegram config: %w", err)
		}
		return s.sendTelegram(ctx, cfg, secret, ev, ts, sentChats)
	default:
		return fmt.Errorf("unsupported channel type %q", ch.Type)
	}
}

func (s *Service) recordDelivery(ch AlertChannel, ev Event, payloadBytes []byte, dedupKey, status string, attempts int, errMsg string, ts int64) {
	if _, err := s.store.CreateAlertDelivery(context.Background(), AlertDelivery{
		EventType:   ev.Type,
		Severity:    string(ev.Severity),
		SubjectKind: ev.Subject.Kind,
		SubjectID:   ev.Subject.ID,
		SubjectName: ev.Subject.Name,
		Message:     ev.Message,
		PayloadJSON: payloadBytes,
		DedupKey:    dedupKey,
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		ChannelType: ch.Type,
		Status:      status,
		Attempts:    attempts,
		Error:       errMsg,
		CreatedAt:   ts,
	}); err != nil {
		s.log.Warn("alerts: record delivery failed", "event", ev.Type, "channel_id", ch.ID, "err", err)
	}
}
