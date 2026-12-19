package ops

import (
	"sync"
)

var (
	defaultMu      sync.RWMutex
	defaultEmitter Emitter
)
