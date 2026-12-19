package store

import (
	"errors"

	"zproxy/internal/platform/db"
)

var (
	ErrNotFound           = db.ErrNotFound
	ErrConflict           = db.ErrConflict
	ErrPortConflict       = errors.New("store: port conflict")
	ErrPortRangeExhausted = errors.New("store: port range exhausted")
	ErrCertInUse          = errors.New("store: certificate in use")
	ErrPlanInUse          = errors.New("store: plan in use")
)

func isUniqueErr(err error) bool     { return db.IsUniqueErr(err) }
func isForeignKeyErr(err error) bool { return db.IsForeignKeyErr(err) }
func boolToInt(b bool) int           { return db.BoolToInt(b) }
