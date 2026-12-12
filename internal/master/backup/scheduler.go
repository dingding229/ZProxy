package backup

import (
	"context"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
)

// localBackupSlot 返回 day 所在日期在 zone 时区下 hour:minute 的时间点（兼容夏令时跳变）。
func localBackupSlot(day time.Time, hour, minute int, zone *time.Location) time.Time {
	y, m, d := day.In(zone).Date()
	candidate := time.Date(y, m, d, hour, minute, 0, 0, zone)
	if local := candidate.In(zone); local.Hour() == hour && local.Minute() == minute {
		return candidate
	}
	for delta := -3 * time.Hour; delta <= 3*time.Hour; delta += time.Minute {
		local := candidate.Add(delta).In(zone)
		if yy, mm, dd := local.Date(); yy == y && mm == m && dd == d && local.Hour()*60+local.Minute() >= hour*60+minute {
			return local
		}
	}
	return candidate
}

func parseHHMM(hhmm string) (hour, minute int) {
	parts := strings.Split(hhmm, ":")
	if len(parts) != 2 {
		return 4, 0
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 4, 0
	}
	return h, m
}

// NextScheduledSlot 返回严格晚于 now 的下一次自动备份计划时间。
func NextScheduledSlot(now time.Time, hhmm string, zone *time.Location) time.Time {
	hour, minute := parseHHMM(hhmm)
	slot := localBackupSlot(now, hour, minute, zone)
	if !slot.After(now) {
		slot = localBackupSlot(now.In(zone).AddDate(0, 0, 1), hour, minute, zone)
	}
	return slot
}

// PrevScheduledSlot 返回早于或等于 now 的最近一次应执行的自动备份时间。
func PrevScheduledSlot(now time.Time, hhmm string, zone *time.Location) time.Time {
	hour, minute := parseHHMM(hhmm)
	slot := localBackupSlot(now, hour, minute, zone)
	if slot.After(now) {
		slot = localBackupSlot(now.In(zone).AddDate(0, 0, -1), hour, minute, zone)
	}
	return slot
}

// IsMissed 判断在 boot 时刻，上一次应执行的自动备份是否被错过。
func IsMissed(boot time.Time, cfg Settings, last *LastResult, zone *time.Location) bool {
	if !cfg.Enabled {
		return false
	}
	prev := PrevScheduledSlot(boot, cfg.Time, zone)
	if last == nil || last.LastSuccessAt <= 0 {
		return true
	}
	return last.LastSuccessAt < prev.Unix()
}

// Start 启动自动备份后台调度协程与旧备份异步校验协程，直到 ctx 取消退出。
func (s *Service) Start(ctx context.Context) {
	s.CleanupStaleTempFiles()
	go func() {
		safego.Run(s.log, "backup.verify_worker", func() {
			s.runVerifyWorker(ctx)
		})
	}()
	boot := s.now()
	go func() {
		ticker := time.NewTicker(s.tickInterval)
		defer ticker.Stop()

		startupChecked := false
		runTick := func() {
			safego.Run(s.log, "backup.scheduler", func() {
				done := watchdog.Begin("auto_backup")
				defer done(nil)
				s.schedulerTick(ctx, boot, &startupChecked)
			})
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runTick()
			case <-s.notifyCh:
				runTick()
			}
		}
	}()
}

// schedulerTick 执行一次调度判定（供 Start 循环与单元测试调用）。
func (s *Service) schedulerTick(ctx context.Context, boot time.Time, startupChecked *bool) bool {
	if ctx.Err() != nil {
		return false
	}
	now := s.now()
	cfg, err := s.LoadSettings(ctx)
	if err != nil {
		s.log.Warn("backup scheduler: load settings failed", "err", err)
		return false
	}
	if !cfg.Enabled {
		return false
	}
	last, err := s.LoadLastResult(ctx)
	if err != nil {
		s.log.Warn("backup scheduler: load last result failed", "err", err)
		return false
	}
	loc := s.store.LoadTimezone(ctx)

	shouldRun := false
	// 1. 启动 1 分钟后检查是否错过上一次应执行的备份，错过则补做一次
	if !*startupChecked && !now.Before(boot.Add(s.startupDelay)) {
		*startupChecked = true
		if IsMissed(boot, cfg, last, loc) {
			shouldRun = true
		}
	}

	// 2. 常规每日定时点判定（仅针对 boot 之后到达的计划点，避免与启动延迟冲突）
	if !shouldRun {
		due := PrevScheduledSlot(now, cfg.Time, loc)
		if due.After(boot) && (last == nil || last.Time < due.Unix()) {
			shouldRun = true
		}
	}

	if !shouldRun {
		return false
	}
	_, _ = s.RunAutoBackup(ctx)
	return true
}
