package store

import (
	"context"
	"time"

	"zproxy/internal/master/mod/ops"
)

// B1：在原仓储侧投影巡检读模型，业务表及其查询仍归原领域所有。
var _ ops.MonitorReader = (*Store)(nil)

func (s *Store) AlertCertificates(ctx context.Context) ([]ops.CertificateExpiry, error) {
	certs, err := s.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ops.CertificateExpiry, len(certs))
	for i, c := range certs {
		out[i] = ops.CertificateExpiry{ID: c.ID, Name: c.Name, NotAfter: c.NotAfter}
	}
	return out, nil
}

func (s *Store) AlertQuotaNode(ctx context.Context, id int64) (ops.QuotaNode, error) {
	n, err := s.GetNode(ctx, id)
	if err != nil {
		return ops.QuotaNode{}, err
	}
	return ops.QuotaNode{ID: n.ID, Name: n.Name, QuotaBytes: n.QuotaBytes,
		Summary: func(ctx context.Context, now time.Time) (ops.QuotaSummary, error) {
			q, _, _, err := s.BuildNodeQuotaSummary(ctx, n, now, s.LoadTimezone(ctx))
			if err != nil {
				return ops.QuotaSummary{}, err
			}
			return ops.QuotaSummary{PeriodStart: q.PeriodStart, UsedBytes: q.UsedBytes, QuotaBytes: q.QuotaBytes}, nil
		},
	}, nil
}

func (s *Store) AlertProbeName(ctx context.Context, id int64) (string, error) {
	t, err := s.GetProbeTarget(ctx, id)
	return t.Name, err
}
