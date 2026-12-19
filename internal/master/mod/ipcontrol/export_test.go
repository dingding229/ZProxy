package ipcontrol

func (m *BlockManager) Running() bool {
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	return m.watchRunning
}
func (m *BlockManager) ResetGeneration() uint64 {
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	return m.watchResetGen
}
func (m *BlockManager) Scheduled() uint64 {
	m.pushMu.Lock()
	defer m.pushMu.Unlock()
	return m.pushScheduled
}
func (m *ListManager) ResetQueueProbe() {
	m.pushMu.Lock()
	m.pushAll = false
	if m.pushTimer != nil {
		m.pushTimer.Stop()
		m.pushTimer = nil
	}
	m.pushMu.Unlock()
	m.pushAfterRestore.Store(false)
}
func (m *ListManager) PopQueuedOrConsumeRestore() (int64, bool, bool) {
	return m.popQueuedOrConsumeRestore()
}
func (m *ListManager) AfterRestore() bool { return m.pushAfterRestore.Load() }
