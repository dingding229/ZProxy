package store

import (
	"zproxy/internal/master/mod/users"

	"errors"

	"zproxy/internal/master/mod/certs"
	"zproxy/internal/platform/db"
)

var (
	ErrNotFound           = db.ErrNotFound
	ErrConflict           = db.ErrConflict
	ErrPortConflict       = errors.New("store: port conflict")
	ErrPortRangeExhausted = users.ErrPortRangeExhausted
	ErrCertInUse          = certs.ErrCertInUse
	ErrPlanInUse          = errors.New("store: plan in use")
)

func isUniqueErr(err error) bool     { return db.IsUniqueErr(err) }
func isForeignKeyErr(err error) bool { return db.IsForeignKeyErr(err) }
func boolToInt(b bool) int           { return db.BoolToInt(b) }
