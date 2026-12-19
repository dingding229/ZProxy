package server

import (
	"context"
	"zproxy/internal/master/mod/auth"
	"zproxy/internal/master/mod/users"
)

const (
	batchIdempotencyTTL = users.BatchIdempotencyTTL
	portalMaxFails      = users.PortalMaxFails
)

type batchUsersResponse = users.BatchUsersResponse
type userDetailDTO = users.UserDetailDTO

func newUserBatchManager() *users.BatchManager { return users.NewBatchManager() }
func withAuthDBGen(ctx context.Context, gen uint64) context.Context {
	return auth.WithAuthDBGen(ctx, gen)
}
