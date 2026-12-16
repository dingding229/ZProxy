import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { AlertChannel, AlertRule } from '@/api/alerts'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

const CATEGORY_LABELS: Record<string, string> = {
  node: '服务器',
  user: '用户',
  cert: '证书',
  probe: '探测',
  access: '访问控制',
  security: '安全',
  system: '系统与备份',
}

export function AlertRuleRow({
  rule,
  channels,
  saving,
  onSave,
}: {
  rule: AlertRule
  channels: AlertChannel[]
  saving: boolean
  onSave: (payload: {
    enabled: boolean
    channel_ids: number[]
    threshold?: Record<string, unknown>
    cooldown_minutes: number
  }) => Promise<boolean>
}) {
  const [enabled, setEnabled] = useState(rule.enabled)
  const [cooldown, setCooldown] = useState(String(rule.cooldown_minutes))
  const [channelIDs, setChannelIDs] = useState<number[]>(rule.channel_ids)
  const [minutes, setMinutes] = useState(String(rule.threshold?.minutes ?? 3))
  const [days, setDays] = useState(String(rule.threshold?.days ?? 3))
  const [consecutive, setConsecutive] = useState(String(rule.threshold?.consecutive ?? 3))
  const [percentsText, setPercentsText] = useState(
    Array.isArray(rule.threshold?.percents)
      ? (rule.threshold.percents as number[]).join(', ')
      : '80, 100',
  )
  const [failCount, setFailCount] = useState(String(rule.threshold?.count ?? 5))
  const [failWindow, setFailWindow] = useState(String(rule.threshold?.window_minutes ?? 10))

  const serverSnap = useMemo(
    () => ({
      enabled: rule.enabled,
      cooldown: String(rule.cooldown_minutes),
      channelIDs: rule.channel_ids,
      minutes: String(rule.threshold?.minutes ?? 3),
      days: String(rule.threshold?.days ?? 3),
      consecutive: String(rule.threshold?.consecutive ?? 3),
      percentsText: Array.isArray(rule.threshold?.percents)
        ? (rule.threshold.percents as number[]).join(', ')
        : '80, 100',
      failCount: String(rule.threshold?.count ?? 5),
      failWindow: String(rule.threshold?.window_minutes ?? 10),
    }),
    [rule],
  )

  const isDirty =
    enabled !== serverSnap.enabled ||
    cooldown !== serverSnap.cooldown ||
    JSON.stringify([...channelIDs].sort()) !== JSON.stringify([...serverSnap.channelIDs].sort()) ||
    minutes !== serverSnap.minutes ||
    days !== serverSnap.days ||
    consecutive !== serverSnap.consecutive ||
    percentsText !== serverSnap.percentsText ||
    failCount !== serverSnap.failCount ||
    failWindow !== serverSnap.failWindow

  const dirtyRef = useRef(false)
  const forceSyncAfterSaveRef = useRef(false)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  const syncFromServer = useCallback((s: typeof serverSnap) => {
    setEnabled(s.enabled)
    setCooldown(s.cooldown)
    setChannelIDs(s.channelIDs)
    setMinutes(s.minutes)
    setDays(s.days)
    setConsecutive(s.consecutive)
    setPercentsText(s.percentsText)
    setFailCount(s.failCount)
    setFailWindow(s.failWindow)
  }, [])

  useEffect(() => {
    if (!dirtyRef.current || forceSyncAfterSaveRef.current) {
      forceSyncAfterSaveRef.current = false
      syncFromServer(serverSnap)
    }
  }, [serverSnap, syncFromServer])

  function toggleChannel(id: number) {
    setChannelIDs((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    )
  }

  function buildThreshold(): Record<string, unknown> | undefined {
    switch (rule.threshold_kind) {
      case 'minutes':
        return { minutes: Number(minutes) || 3 }
      case 'days':
        return { days: Number(days) || 3 }
      case 'consecutive':
        return { consecutive: Number(consecutive) || 3 }
      case 'percents': {
        const nums = percentsText
          .split(/[,\s]+/)
          .map((s) => Number(s.trim()))
          .filter((n) => Number.isInteger(n) && n >= 1 && n <= 100)
        return { percents: nums.length > 0 ? nums : [80, 100] }
      }
      case 'login_failed':
        return {
          count: Number(failCount) || 5,
          window_minutes: Number(failWindow) || 10,
        }
      default:
        return undefined
    }
  }

  return (
    <div className="flex flex-col gap-2.5 rounded-[8px] border border-border bg-muted/20 p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex cursor-pointer items-center gap-2 text-[13.5px] font-semibold text-foreground">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
              />
              <span>{rule.label}</span>
            </label>
            <Badge variant="default">{CATEGORY_LABELS[rule.category] ?? rule.category}</Badge>
            {rule.is_recovery && <Badge variant="success">恢复类（免冷却）</Badge>}
            {isDirty && <Badge variant="warning">有未保存修改</Badge>}
          </div>
          <p className="mt-0.5 text-[12px] text-muted-foreground">{rule.description}</p>
        </div>
        <div className="flex items-center gap-1.5">
          {isDirty && (
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={saving}
              onClick={() => syncFromServer(serverSnap)}
            >
              撤销
            </Button>
          )}
          <Button
            variant="default"
            size="xs"
            disabled={!isDirty || saving}
            onClick={() => {
              const threshold = buildThreshold()
              const nextCooldown = rule.is_recovery ? 0 : Math.max(0, Number(cooldown) || 0)
              void onSave({
                enabled,
                channel_ids: channelIDs,
                threshold,
                cooldown_minutes: nextCooldown,
              }).then((ok) => {
                if (!ok) return
                forceSyncAfterSaveRef.current = true
                setCooldown(String(nextCooldown))
                if (threshold) {
                  if (typeof threshold.minutes === 'number') setMinutes(String(threshold.minutes))
                  if (typeof threshold.days === 'number') setDays(String(threshold.days))
                  if (typeof threshold.consecutive === 'number') {
                    setConsecutive(String(threshold.consecutive))
                  }
                  if (Array.isArray(threshold.percents)) {
                    setPercentsText((threshold.percents as number[]).join(', '))
                  }
                  if (typeof threshold.count === 'number') setFailCount(String(threshold.count))
                  if (typeof threshold.window_minutes === 'number') {
                    setFailWindow(String(threshold.window_minutes))
                  }
                }
              })
            }}
          >
            保存
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3 text-[12px]">
        {rule.threshold_kind === 'minutes' && (
          <div className="flex items-center gap-1.5">
            <span className="text-muted-foreground">持续离线(分钟)</span>
            <Input
              type="number"
              min={1}
              max={1440}
              value={minutes}
              onChange={(e) => setMinutes(e.target.value)}
              className="h-7 w-[76px] text-[12px]"
            />
          </div>
        )}
        {rule.threshold_kind === 'days' && (
          <div className="flex items-center gap-1.5">
            <span className="text-muted-foreground">提前提醒(天)</span>
            <Input
              type="number"
              min={1}
              max={365}
              value={days}
              onChange={(e) => setDays(e.target.value)}
              className="h-7 w-[76px] text-[12px]"
            />
          </div>
        )}
        {rule.threshold_kind === 'consecutive' && (
          <div className="flex items-center gap-1.5">
            <span className="text-muted-foreground">连续失败(次)</span>
            <Input
              type="number"
              min={1}
              max={100}
              value={consecutive}
              onChange={(e) => setConsecutive(e.target.value)}
              className="h-7 w-[76px] text-[12px]"
            />
          </div>
        )}
        {rule.threshold_kind === 'percents' && (
          <div className="flex items-center gap-1.5">
            <span className="text-muted-foreground">百分比阈值(%)</span>
            <Input
              value={percentsText}
              onChange={(e) => setPercentsText(e.target.value)}
              placeholder="80, 100"
              className="h-7 w-[130px] text-[12px]"
            />
          </div>
        )}
        {rule.threshold_kind === 'login_failed' && (
          <>
            <div className="flex items-center gap-1.5">
              <span className="text-muted-foreground">失败次数</span>
              <Input
                type="number"
                min={1}
                max={100}
                value={failCount}
                onChange={(e) => setFailCount(e.target.value)}
                className="h-7 w-[72px] text-[12px]"
              />
            </div>
            <div className="flex items-center gap-1.5">
              <span className="text-muted-foreground">窗口(分钟)</span>
              <Input
                type="number"
                min={1}
                max={1440}
                value={failWindow}
                onChange={(e) => setFailWindow(e.target.value)}
                className="h-7 w-[72px] text-[12px]"
              />
            </div>
          </>
        )}

        {!rule.is_recovery && (
          <div className="flex items-center gap-1.5">
            <span className="text-muted-foreground">冷却(分钟)</span>
            <Input
              type="number"
              min={0}
              max={10080}
              value={cooldown}
              onChange={(e) => setCooldown(e.target.value)}
              className="h-7 w-[76px] text-[12px]"
            />
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground">通知渠道：</span>
          {channels.length === 0 ? (
            <span className="text-muted-foreground">（暂无渠道）</span>
          ) : (
            <>
              <span className="text-[11.5px] text-muted-foreground">
                {channelIDs.length === 0 ? '全部已启用渠道' : ''}
              </span>
              {channels.map((ch) => (
                <label
                  key={ch.id}
                  className="inline-flex cursor-pointer items-center gap-1 rounded-[6px] border border-border bg-card px-2 py-0.5 text-[11.5px]"
                >
                  <input
                    type="checkbox"
                    checked={channelIDs.includes(ch.id)}
                    onChange={() => toggleChannel(ch.id)}
                  />
                  <span>{ch.name}</span>
                </label>
              ))}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
