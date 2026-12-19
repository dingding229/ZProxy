package ops

// White-box bridges for external tests that also exercise the real store adapters.
const DefaultHTTPTimeoutForTest = defaultHTTPTimeout
const AlertMapHardCapForTest = alertMapHardCap

var CertExpiringTierForTest = certExpiringTier
var SanitizeErrorForTest = sanitizeError
var DeliverForTest = (*Service).deliverWithRetry
var EncryptForTest = (*Service).encryptSecret
var DecryptForTest = (*Service).decryptSecret
var SendWebhookForTest = (*Service).sendWebhook
var MaybeEmitAlertForTest = (*Collector).maybeEmitAlert

func (s *Service) SetRuleLoadHookForTest(hook func()) {
	s.ruleMu.Lock()
	s.ruleLoadHook = hook
	s.ruleMu.Unlock()
}

func (s *Service) LoginCountersForTest() map[[32]byte][]int64 { return s.loginFailAttempts }

func (c *Collector) AlertMapSizesForTest() (int, int) {
	c.alertMu.Lock()
	defer c.alertMu.Unlock()
	return len(c.recentHits), len(c.lastAlertDay)
}
