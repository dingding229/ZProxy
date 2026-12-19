package certs

import "context"

var ComputeBackoff = computeBackoff

func (s *Service) RenewCertSync(ctx context.Context, c Certificate, logStep func(string), actor, ip string) error {
	return s.renewCertSync(ctx, c, logStep, actor, ip)
}
func (s *Service) Busy(id int64) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.busyCerts[id] }
