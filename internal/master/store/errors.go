package store

import (
	"errors"
	"strings"
)

var (
	ErrNotFound           = errors.New("store: not found")
	ErrConflict           = errors.New("store: conflict")
	ErrPortConflict       = errors.New("store: port conflict")
	ErrPortRangeExhausted = errors.New("store: port range exhausted")
	ErrCertInUse          = errors.New("store: certificate in use")
	ErrPlanInUse          = errors.New("store: plan in use")
)

func isUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func isForeignKeyErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "FOREIGN KEY constraint failed")
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
