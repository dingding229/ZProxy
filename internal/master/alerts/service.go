package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

const (
	AlertKeyPurpose       = "zproxy-alert-channel-v1"
	defaultMaxRetries     = 3
	defaultRetryBaseDelay = 1 * time.Second
	defaultHTTPTimeout    = 10 * time.Second
)

var (
	ErrChannelNeedsReentry = errors.New("alerts: channel secret requires re-entry")
	ErrUnknownEventType    = errors.New("alerts: unknown event type")
)

// ChannelView 是返回给 API/前端的安全渠道视图（不包含明文或密文凭据）。
type ChannelView struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Type         string          `json:"type"`
	Enabled      bool            `json:"enabled"`
	Config       json.RawMessage `json:"config"`
	HasSecret    bool            `json:"has_secret"`
	SecretMasked string          `json:"secret_masked"`
	NeedsReentry bool            `json:"needs_reentry"`
	CreatedAt    int64           `json:"created_at"`
	UpdatedAt    int64           `json:"updated_at"`
}

// ChannelInput 是创建/更新渠道的请求输入。
type ChannelInput struct {
	Name        string          `json:"name"`
	Type        string          `json:"type"`
	Enabled     *bool           `json:"enabled,omitempty"`
	Config      json.RawMessage `json:"config"`
	Secret      string          `json:"secret,omitempty"`
	ClearSecret bool            `json:"clear_secret,omitempty"`
}

// RuleUpdateInput 是更新单条告警规则的请求输入。
type RuleUpdateInput struct {
	Enabled         *bool           `json:"enabled,omitempty"`
	ChannelIDs      []int64         `json:"channel_ids,omitempty"`
	Threshold       json.RawMessage `json:"threshold,omitempty"`
	CooldownMinutes *int            `json:"cooldown_minutes,omitempty"`
}

// TestResult 是测试渠道发送的返回结果。
type TestResult struct {
	OK       bool   `json:"ok"`
	Status   string `json:"status"`
	Attempts int    `json:"attempts"`
	Error    string `json:"error,omitempty"`
}

type Option func(*Service)

func WithNow(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

func WithHTTPClient(c *http.Client) Option {
	return func(s *Service) {
		if c != nil {
			s.httpClient = c
		}
	}
}

func WithMasterKey(key []byte) Option {
	return func(s *Service) {
		if len(key) > 0 {
			s.masterKey = append([]byte(nil), key...)
		}
	}
}

func WithTelegramBaseURL(u string) Option {
	return func(s *Service) {
		s.telegramBaseURL = u
	}
}

func WithRetryBaseDelay(d time.Duration) Option {
	return func(s *Service) {
		if d >= 0 {
			s.retryBaseDelay = d
		}
	}
}

func WithSyncDispatch(syncMode bool) Option {
	return func(s *Service) {
		s.syncDispatch = syncMode
	}
}

func WithIsNodeOnline(fn func(nodeID int64) bool) Option {
	return func(s *Service) {
		s.isNodeOnline = fn
	}
}

type Service struct {
	store           *store.Store
	dataDir         string
	log             *slog.Logger
	now             func() time.Time
	httpClient      *http.Client
	telegramBaseURL string
	retryBaseDelay  time.Duration
	maxRetries      int
	syncDispatch    bool
	isNodeOnline    func(nodeID int64) bool

	keyMu     sync.Mutex
	masterKey []byte
	alertKey  []byte

	dedupMu  sync.Mutex
	lastSent map[string]int64

	// 监控状态
	monMu             sync.Mutex
	offlineSince      map[int64]int64
	alertedOffline    map[int64]bool
	seenOnline        map[int64]bool
	probeFailCounts   map[string]int
	loginFailAttempts map[string][]int64

	wg sync.WaitGroup
}

func NewService(st *store.Store, dataDir string, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		store:             st,
		dataDir:           dataDir,
		log:               log,
		now:               time.Now,
		httpClient:        &http.Client{Timeout: defaultHTTPTimeout},
		retryBaseDelay:    defaultRetryBaseDelay,
		maxRetries:        defaultMaxRetries,
		lastSent:          make(map[string]int64),
		offlineSince:      make(map[int64]int64),
		alertedOffline:    make(map[int64]bool),
		seenOnline:        make(map[int64]bool),
		probeFailCounts:   make(map[string]int),
		loginFailAttempts: make(map[string][]int64),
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
		mk, err = auth.LoadOrCreateSecretKey(s.dataDir)
		if err != nil {
			return nil, err
		}
		s.masterKey = mk
	}
	s.alertKey = auth.DeriveSubKey(mk, AlertKeyPurpose)
	return s.alertKey, nil
}

func (s *Service) ReloadKeyCache() {
	s.keyMu.Lock()
	s.alertKey = nil
	s.keyMu.Unlock()
}

func (s *Service) encryptSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	k, err := s.getAlertKey()
	if err != nil {
		return "", err
	}
	return auth.EncryptSecret(k, []byte(plain))
}

func (s *Service) decryptSecret(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	k, err := s.getAlertKey()
	if err != nil {
		return "", err
	}
	b, err := auth.DecryptSecret(k, encoded)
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

func toChannelView(ch store.AlertChannel) ChannelView {
	hasSecret := ch.SecretEnc != ""
	return ChannelView{
		ID:           ch.ID,
		Name:         ch.Name,
		Type:         ch.Type,
		Enabled:      ch.Enabled,
		Config:       ch.ConfigJSON,
		HasSecret:    hasSecret,
		SecretMasked: MaskSecret(hasSecret),
		NeedsReentry: ch.NeedsReentry,
		CreatedAt:    ch.CreatedAt,
		UpdatedAt:    ch.UpdatedAt,
	}
}

func validateChannelConfig(chType string, raw json.RawMessage) (json.RawMessage, error) {
	switch chType {
	case store.AlertChannelTelegram:
		var cfg TelegramConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("invalid telegram config: %w", err)
		}
		cfg.ChatID = strings.TrimSpace(cfg.ChatID)
		cfg.APIBaseURL = strings.TrimSpace(cfg.APIBaseURL)
		if len(parseChatIDs(cfg.ChatID)) == 0 {
			return nil, errors.New("telegram chat_id is required")
		}
		if cfg.APIBaseURL != "" {
			if err := validateHTTPURL(cfg.APIBaseURL); err != nil {
				return nil, fmt.Errorf("invalid api_base_url: %w", err)
			}
		}
		b, _ := json.Marshal(cfg)
		return b, nil

	case store.AlertChannelWebhook:
		var cfg WebhookConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("invalid webhook config: %w", err)
		}
		cfg.URL = strings.TrimSpace(cfg.URL)
		if err := validateHTTPURL(cfg.URL); err != nil {
			return nil, fmt.Errorf("invalid webhook url: %w", err)
		}
		b, _ := json.Marshal(cfg)
		return b, nil

	default:
		return nil, fmt.Errorf("unsupported channel type %q (supported: telegram, webhook)", chType)
	}
}

func (s *Service) ListChannels(ctx context.Context) ([]ChannelView, error) {
	list, err := s.store.ListAlertChannels(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ChannelView, 0, len(list))
	for _, ch := range list {
		out = append(out, toChannelView(ch))
	}
	return out, nil
}

func (s *Service) CreateChannel(ctx context.Context, in ChannelInput) (ChannelView, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len([]rune(name)) > 64 {
		return ChannelView{}, errors.New("channel name must be 1 to 64 characters")
	}
	chType := strings.TrimSpace(in.Type)
	cfgJSON, err := validateChannelConfig(chType, in.Config)
	if err != nil {
		return ChannelView{}, err
	}
	secret := strings.TrimSpace(in.Secret)
	if chType == store.AlertChannelTelegram && secret == "" {
		return ChannelView{}, errors.New("telegram bot_token (secret) is required")
	}
	secretEnc, err := s.encryptSecret(secret)
	if err != nil {
		return ChannelView{}, fmt.Errorf("encrypt channel secret: %w", err)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	created, err := s.store.CreateAlertChannel(ctx, store.AlertChannel{
		Name:       name,
		Type:       chType,
		Enabled:    enabled,
		ConfigJSON: cfgJSON,
		SecretEnc:  secretEnc,
	})
	if err != nil {
		return ChannelView{}, err
	}
	return toChannelView(created), nil
}

func (s *Service) UpdateChannel(ctx context.Context, id int64, in ChannelInput) (ChannelView, error) {
	existing, err := s.store.GetAlertChannel(ctx, id)
	if err != nil {
		return ChannelView{}, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = existing.Name
	}
	if len([]rune(name)) > 64 {
		return ChannelView{}, errors.New("channel name must be 1 to 64 characters")
	}
	chType := strings.TrimSpace(in.Type)
	if chType == "" {
		chType = existing.Type
	}
	if chType != existing.Type {
		return ChannelView{}, errors.New("channel type cannot be changed")
	}
	cfgRaw := in.Config
	if len(cfgRaw) == 0 {
		cfgRaw = existing.ConfigJSON
	}
	cfgJSON, err := validateChannelConfig(chType, cfgRaw)
	if err != nil {
		return ChannelView{}, err
	}

	secretEnc := existing.SecretEnc
	needsReentry := existing.NeedsReentry
	if in.ClearSecret {
		if chType == store.AlertChannelTelegram {
			return ChannelView{}, errors.New("telegram bot_token cannot be cleared")
		}
		secretEnc = ""
		needsReentry = false
	} else if trimmed := strings.TrimSpace(in.Secret); trimmed != "" {
		enc, err := s.encryptSecret(trimmed)
		if err != nil {
			return ChannelView{}, fmt.Errorf("encrypt channel secret: %w", err)
		}
		secretEnc = enc
		needsReentry = false
	}

	enabled := existing.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	updated, err := s.store.UpdateAlertChannel(ctx, store.AlertChannel{
		ID:           existing.ID,
		Name:         name,
		Type:         chType,
		Enabled:      enabled,
		ConfigJSON:   cfgJSON,
		SecretEnc:    secretEnc,
		NeedsReentry: needsReentry,
	})
	if err != nil {
		return ChannelView{}, err
	}
	return toChannelView(updated), nil
}

func (s *Service) DeleteChannel(ctx context.Context, id int64) error {
	return s.store.DeleteAlertChannel(ctx, id)
}

// ---------- 规则管理 ----------

func (s *Service) ListRules(ctx context.Context) ([]RuleView, error) {
	saved, err := s.store.ListAlertRules(ctx)
	if err != nil {
		return nil, err
	}
	byType := make(map[string]store.AlertRule, len(saved))
	for _, r := range saved {
		byType[r.EventType] = r
	}
	specs := AllEventSpecs()
	out := make([]RuleView, 0, len(specs))
	for _, sp := range specs {
		rv := RuleView{
			EventType:       sp.Type,
			Category:        sp.Category,
			Label:           sp.Label,
			Description:     sp.Description,
			IsRecovery:      sp.IsRecovery,
			ThresholdKind:   sp.ThresholdKind,
			Enabled:         sp.DefaultEnabled,
			ChannelIDs:      []int64{},
			Threshold:       sp.DefaultThresh,
			CooldownMinutes: sp.DefaultCooldown,
		}
		if r, ok := byType[sp.Type]; ok {
			rv.Enabled = r.Enabled
			rv.ChannelIDs = r.ChannelIDs
			if rv.ChannelIDs == nil {
				rv.ChannelIDs = []int64{}
			}
			if len(r.ThresholdJSON) > 0 && string(r.ThresholdJSON) != "{}" {
				rv.Threshold = r.ThresholdJSON
			}
			rv.CooldownMinutes = r.CooldownMinutes
			rv.UpdatedAt = r.UpdatedAt
		}
		out = append(out, rv)
	}
	return out, nil
}

func (s *Service) GetRule(ctx context.Context, eventType string) (RuleView, error) {
	sp, ok := LookupEventSpec(eventType)
	if !ok {
		return RuleView{}, ErrUnknownEventType
	}
	rv := RuleView{
		EventType:       sp.Type,
		Category:        sp.Category,
		Label:           sp.Label,
		Description:     sp.Description,
		IsRecovery:      sp.IsRecovery,
		ThresholdKind:   sp.ThresholdKind,
		Enabled:         sp.DefaultEnabled,
		ChannelIDs:      []int64{},
		Threshold:       sp.DefaultThresh,
		CooldownMinutes: sp.DefaultCooldown,
	}
	r, err := s.store.GetAlertRule(ctx, eventType)
	if err == nil {
		rv.Enabled = r.Enabled
		rv.ChannelIDs = r.ChannelIDs
		if rv.ChannelIDs == nil {
			rv.ChannelIDs = []int64{}
		}
		if len(r.ThresholdJSON) > 0 && string(r.ThresholdJSON) != "{}" {
			rv.Threshold = r.ThresholdJSON
		}
		rv.CooldownMinutes = r.CooldownMinutes
		rv.UpdatedAt = r.UpdatedAt
	} else if !errors.Is(err, store.ErrNotFound) {
		return RuleView{}, err
	}
	return rv, nil
}

func (s *Service) UpdateRule(ctx context.Context, eventType string, in RuleUpdateInput) (RuleView, error) {
	sp, ok := LookupEventSpec(eventType)
	if !ok {
		return RuleView{}, ErrUnknownEventType
	}
	cur, err := s.GetRule(ctx, eventType)
	if err != nil {
		return RuleView{}, err
	}

	enabled := cur.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	cids := cur.ChannelIDs
	if in.ChannelIDs != nil {
		seen := make(map[int64]bool, len(in.ChannelIDs))
		clean := make([]int64, 0, len(in.ChannelIDs))
		for _, id := range in.ChannelIDs {
			if id > 0 && !seen[id] {
				seen[id] = true
				clean = append(clean, id)
			}
		}
		cids = clean
	}
	thresh := cur.Threshold
	if len(in.Threshold) > 0 {
		validated, err := ValidateThreshold(sp, in.Threshold)
		if err != nil {
			return RuleView{}, err
		}
		thresh = validated
	}
	cooldown := cur.CooldownMinutes
	if in.CooldownMinutes != nil {
		if *in.CooldownMinutes < 0 || *in.CooldownMinutes > 10080 {
			return RuleView{}, errors.New("cooldown_minutes must be between 0 and 10080")
		}
		cooldown = *in.CooldownMinutes
	}
	if sp.IsRecovery {
		cooldown = 0
	}

	if _, err := s.store.UpsertAlertRule(ctx, store.AlertRule{
		EventType:       eventType,
		Enabled:         enabled,
		ChannelIDs:      cids,
		ThresholdJSON:   thresh,
		CooldownMinutes: cooldown,
	}); err != nil {
		return RuleView{}, err
	}
	return s.GetRule(ctx, eventType)
}

// RuleThreshold 返回指定事件类型当前的阈值配置（未保存时返回默认值）。
func (s *Service) RuleThreshold(ctx context.Context, eventType string) ThresholdConfig {
	sp, ok := LookupEventSpec(eventType)
	if !ok {
		return ThresholdConfig{}
	}
	rv, err := s.GetRule(ctx, eventType)
	if err != nil {
		return parseThreshold(sp.DefaultThresh, sp.DefaultThresh)
	}
	return parseThreshold(rv.Threshold, sp.DefaultThresh)
}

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

	nowUnix := s.now().Unix()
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
		s.lastSent[dedupKey] = nowUnix
	}
	s.dedupMu.Unlock()

	channels, err := s.selectTargetChannels(ctx, rule.ChannelIDs)
	if err != nil {
		s.log.Warn("alerts: select target channels failed", "type", ev.Type, "err", err)
		return
	}
	if len(channels) == 0 {
		return
	}

	for _, ch := range channels {
		ch := ch
		if s.syncDispatch {
			s.deliverWithRetry(context.Background(), ch, ev, dedupKey, nowUnix, s.maxRetries)
		} else {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.deliverWithRetry(context.Background(), ch, ev, dedupKey, nowUnix, s.maxRetries)
			}()
		}
	}
}

func (s *Service) selectTargetChannels(ctx context.Context, ruleChannelIDs []int64) ([]store.AlertChannel, error) {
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
	out := make([]store.AlertChannel, 0, len(all))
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
		OK:       status == store.AlertDeliverySent,
		Status:   status,
		Attempts: attempts,
		Error:    errMsg,
	}, nil
}

func (s *Service) deliverWithRetry(ctx context.Context, ch store.AlertChannel, ev Event, dedupKey string, ts int64, maxRetries int) (status string, attempts int, errMsg string) {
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
			errMsg = "decrypt channel secret failed"
			s.recordDelivery(ch, ev, payloadBytes, dedupKey, store.AlertDeliveryFailed, 1, errMsg, ts)
			return store.AlertDeliveryFailed, 1, errMsg
		}
		secret = dec
	}

	var sendErr error
	totalAttempts := maxRetries + 1
	for attempt := 1; attempt <= totalAttempts; attempt++ {
		attempts = attempt
		reqCtx, cancel := context.WithTimeout(ctx, defaultHTTPTimeout)
		sendErr = s.deliverOnce(reqCtx, ch, secret, ev, payloadBytes, ts)
		cancel()
		if sendErr == nil {
			s.recordDelivery(ch, ev, payloadBytes, dedupKey, store.AlertDeliverySent, attempts, "", ts)
			return store.AlertDeliverySent, attempts, ""
		}
		if attempt < totalAttempts && s.retryBaseDelay > 0 {
			backoff := s.retryBaseDelay << uint(attempt-1)
			select {
			case <-ctx.Done():
				break
			case <-time.After(backoff):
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
	s.recordDelivery(ch, ev, payloadBytes, dedupKey, store.AlertDeliveryFailed, attempts, errMsg, ts)
	return store.AlertDeliveryFailed, attempts, errMsg
}

func (s *Service) deliverOnce(ctx context.Context, ch store.AlertChannel, secret string, ev Event, payloadBytes []byte, ts int64) error {
	switch ch.Type {
	case store.AlertChannelWebhook:
		var cfg WebhookConfig
		if err := json.Unmarshal(ch.ConfigJSON, &cfg); err != nil {
			return fmt.Errorf("parse webhook config: %w", err)
		}
		return s.sendWebhook(ctx, cfg, secret, payloadBytes)
	case store.AlertChannelTelegram:
		var cfg TelegramConfig
		if err := json.Unmarshal(ch.ConfigJSON, &cfg); err != nil {
			return fmt.Errorf("parse telegram config: %w", err)
		}
		return s.sendTelegram(ctx, cfg, secret, ev, ts)
	default:
		return fmt.Errorf("unsupported channel type %q", ch.Type)
	}
}

func (s *Service) recordDelivery(ch store.AlertChannel, ev Event, payloadBytes []byte, dedupKey, status string, attempts int, errMsg string, ts int64) {
	if _, err := s.store.CreateAlertDelivery(context.Background(), store.AlertDelivery{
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
