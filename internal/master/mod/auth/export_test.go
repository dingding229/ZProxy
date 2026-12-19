package auth

import (
	"context"
	"sync"
	"time"
)

const (
	TestDefaultMaxFailures = defaultRateMaxFailures
	TestEpochInterval      = authEpochCheckInterval
	TestLockoutDuration    = userLockoutDuration
	TestMaxFailures        = maxUserLoginFailures
	TestRateLimiterCap     = rateLimiterMaxEntries
)

func (s *Service) PasswordTestHook() *func()  { return &s.afterPasswordVerifyHook }
func (s *Service) LoadTestHook() *func()      { return &s.authLoadHook }
func (s *Service) CacheMutex() *sync.RWMutex  { return &s.sessionCacheMu }
func (s *Service) LastEpochError() time.Time  { return s.lastEpochErr }
func (s *Service) LastEpochCheck() *time.Time { return &s.lastEpochCheck }
func (s *Service) EpochInit() bool            { return s.authEpochInit }
func (s *Service) CheckLockout(ctx context.Context, u string) (bool, error) {
	return s.checkUserLockout(ctx, u)
}
func (s *Service) RecordFailure(ctx context.Context, u string) { s.recordUserLoginFailure(ctx, u) }
func (rl *RateLimiter) FailureCount() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.failures)
}
