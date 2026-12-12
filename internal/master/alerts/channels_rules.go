package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"zproxy/internal/master/store"
)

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
	// SEC-05：Telegram 修改 api_base_url 时禁止继承已存 bot_token，防止掩码密钥外泄至新目标
	if chType == store.AlertChannelTelegram && strings.TrimSpace(in.Secret) == "" {
		var oldCfg, newCfg TelegramConfig
		_ = json.Unmarshal(existing.ConfigJSON, &oldCfg)
		_ = json.Unmarshal(cfgJSON, &newCfg)
		if strings.TrimRight(strings.TrimSpace(oldCfg.APIBaseURL), "/") != strings.TrimRight(strings.TrimSpace(newCfg.APIBaseURL), "/") {
			return ChannelView{}, errors.New("changing telegram api_base_url requires re-entering bot_token")
		}
	}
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
	s.ruleMu.RLock()
	if s.ruleCacheLoaded {
		if cached, hit := s.ruleCache[eventType]; hit {
			s.ruleMu.RUnlock()
			return cloneRuleView(cached), nil
		}
	}
	gen := s.ruleGen
	hook := s.ruleLoadHook
	s.ruleMu.RUnlock()

	if all, err := s.ListRules(ctx); err == nil {
		if hook != nil {
			hook()
		}
		var found RuleView
		var hit bool
		for _, rv := range all {
			if rv.EventType == eventType {
				found = cloneRuleView(rv)
				hit = true
				break
			}
		}
		s.ruleMu.Lock()
		if s.ruleGen == gen {
			clear(s.ruleCache)
			for _, rv := range all {
				s.ruleCache[rv.EventType] = cloneRuleView(rv)
			}
			s.ruleCacheLoaded = true
		}
		s.ruleMu.Unlock()
		if hit {
			return found, nil
		}
	} else {
		return RuleView{}, err
	}
	return RuleView{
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
	}, nil
}

func cloneRuleView(rv RuleView) RuleView {
	if rv.ChannelIDs != nil {
		rv.ChannelIDs = append([]int64(nil), rv.ChannelIDs...)
	}
	if rv.Threshold != nil {
		rv.Threshold = append(json.RawMessage(nil), rv.Threshold...)
	}
	return rv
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
	s.InvalidateRuleCache()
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
