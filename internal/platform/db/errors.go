package db

import (
	"errors"
	"strings"
)

var (
	ErrNotFound           = errors.New("store: not found")
	ErrConflict           = errors.New("store: conflict")
	ErrRestoreUnavailable = errors.New("store: database unavailable after failed restore rollback")
)

func IsUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func IsForeignKeyErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "FOREIGN KEY constraint failed")
}

func BoolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
