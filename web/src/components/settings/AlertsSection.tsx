import { useEffect, useState } from 'react'
import { Bell, Pencil, Plus, RefreshCw, Send, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  useAlertChannels,
  useAlertDeliveries,
  useAlertRules,
  useCreateAlertChannel,
  useDeleteAlertChannel,
  useTestAlertChannel,
  useUpdateAlertChannel,
  useUpdateAlertRule,
  type AlertChannel,
  type AlertChannelType,
  type AlertRule,
} from '@/api/alerts'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs } from '@/components/ui/tabs'

type AlertsTab = 'channels' | 'rules' | 'deliveries'

const CATEGORY_LABELS: Record<string, string> = {
  node: '节点',
  user: '用户',
  cert: '证书',
  probe: '探测',
  access: '访问控制',
  security: '安全',
  system: '系统与备份',
}

function getErrMsg(err: unknown, fallback: string): string {
  if (err instanceof ApiError) return err.message
  if (err instanceof Error) return err.message
  return fallback
}

function channelSummary(ch: AlertChannel): string {
  if (ch.type === 'telegram') {
    const cid = String(ch.config?.chat_id ?? '')
    return cid ? `Chat ID: ${cid}` : 'Telegram Bot'
  }
  const url = String(ch.config?.url ?? '')
  return url || 'Webhook'
}

export function AlertsSection() {
  const [tab, setTab] = useState<AlertsTab>('channels')
  const channelsQ = useAlertChannels()
  const rulesQ = useAlertRules()

  const createCh = useCreateAlertChannel()
  const updateCh = useUpdateAlertChannel()
  const deleteCh = useDeleteAlertChannel()
  const testCh = useTestAlertChannel()
  const updateRule = useUpdateAlertRule()

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editing, setEditing] = useState<AlertChannel | null>(null)
  const [deleting, setDeleting] = useState<AlertChannel | null>(null)

  // Channel form state
  const [chName, setChName] = useState('')
  const [chType, setChType] = useState<AlertChannelType>('webhook')
  const [chEnabled, setChEnabled] = useState(true)
  const [whURL, setWhURL] = useState('')
  const [tgChatID, setTgChatID] = useState('')
  const [tgAPIBase, setTgAPIBase] = useState('')
  const [chSecret, setChSecret] = useState('')
  const [clearSecret, setClearSecret] = useState(false)

  // Deliveries filter state
  const [delivStatus, setDelivStatus] = useState('')
  const [delivEvent, setDelivEvent] = useState('')
  const [delivOffset, setDelivOffset] = useState(0)
  const delivLimit = 20
  const deliveriesQ = useAlertDeliveries({
    event_type: delivEvent || undefined,
    status: delivStatus || undefined,
    limit: delivLimit,
    offset: delivOffset,
  })

  const channels = channelsQ.data ?? []
  const rules = rulesQ.data ?? []

  function openCreateDialog() {
    setEditing(null)
    setChName('')
    setChType('webhook')
    setChEnabled(true)
    setWhURL('')
    setTgChatID('')
    setTgAPIBase('')
    setChSecret('')
    setClearSecret(false)
    setDialogOpen(true)
  }

  function openEditDialog(ch: AlertChannel) {
    setEditing(ch)
    setChName(ch.name)
    setChType(ch.type)
    setChEnabled(ch.enabled)
    setWhURL(ch.type === 'webhook' ? String(ch.config?.url ?? '') : '')
    setTgChatID(ch.type === 'telegram' ? String(ch.config?.chat_id ?? '') : '')
    setTgAPIBase(ch.type === 'telegram' ? String(ch.config?.api_base_url ?? '') : '')
    setChSecret('')
    setClearSecret(false)
    setDialogOpen(true)
  }

  async function handleSaveChannel() {
    const name = chName.trim()
    if (!name) {
      toast.error('请输入渠道名称')
      return
    }
    const config: Record<string, unknown> =
      chType === 'telegram'
        ? {
            chat_id: tgChatID.trim(),
            ...(tgAPIBase.trim() ? { api_base_url: tgAPIBase.trim() } : {}),
          }
        : { url: whURL.trim() }

    try {
      if (editing) {
        await updateCh.mutateAsync({
          id: editing.id,
          req: {
            name,
            type: chType,
            enabled: chEnabled,
            config,
            ...(chSecret.trim() ? { secret: chSecret.trim() } : {}),
            ...(clearSecret ? { clear_secret: true } : {}),
          },
        })
        toast.success('通知渠道已更新')
      } else {
        await createCh.mutateAsync({
          name,
          type: chType,
          enabled: chEnabled,
          config,
          ...(chSecret.trim() ? { secret: chSecret.trim() } : {}),
        })
        toast.success('通知渠道已创建')
      }
      setDialogOpen(false)
    } catch (err) {
      toast.error(getErrMsg(err, '保存通知渠道失败'))
    }
  }

  async function handleConfirmDelete() {
    if (!deleting) return
    try {
      await deleteCh.mutateAsync(deleting.id)
      toast.success(`已删除渠道 ${deleting.name}`)
      setDeleting(null)
    } catch (err) {
      toast.error(getErrMsg(err, '删除通知渠道失败'))
    }
  }

  async function handleTestChannel(ch: AlertChannel) {
    try {
      const res = await testCh.mutateAsync(ch.id)
      if (res.ok) {
        toast.success(`测试消息已发送至 ${ch.name}`)
      } else {
        toast.error(`测试发送失败：${res.error || '请检查渠道配置'}`)
      }
    } catch (err) {
      toast.error(getErrMsg(err, '发送测试消息失败'))
    }
  }

  return (
    <Card id="settings-alerts">
      <CardHeader>
        <div>
          <CardTitle className="flex items-center gap-2">
            <Bell className="size-4 text-primary-ink" />
            <span>通知</span>
          </CardTitle>
          <CardDescription>
            配置 Telegram Bot 与 Webhook 告警渠道、各事件通知开关与阈值，以及近 30 天发送历史
          </CardDescription>
        </div>
        {tab === 'channels' && (
          <Button size="xs" onClick={openCreateDialog}>
            <Plus />
            新增渠道
          </Button>
        )}
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        <Tabs<AlertsTab>
          value={tab}
          onChange={setTab}
          items={[
            { value: 'channels', label: '渠道配置', badge: channels.length },
            { value: 'rules', label: '事件矩阵', badge: rules.length },
            {
              value: 'deliveries',
              label: '发送历史',
              badge: deliveriesQ.data?.total,
            },
          ]}
        />

        {tab === 'channels' && (
          <div className="flex flex-col gap-2.5">
            {channelsQ.isLoading ? (
              <div className="flex flex-col gap-2">
                <Skeleton className="h-14 w-full" />
                <Skeleton className="h-14 w-full" />
              </div>
            ) : channelsQ.isError ? (
              <ErrorState
                title="加载通知渠道失败"
                message={getErrMsg(channelsQ.error, '请稍后重试')}
                onRetry={() => void channelsQ.refetch()}
              />
            ) : channels.length === 0 ? (
              <div className="rounded-[8px] border border-dashed border-border py-8 text-center text-[13px] text-muted-foreground">
                尚未配置任何通知渠道，点击右上角「新增渠道」开始配置。
              </div>
            ) : (
              channels.map((ch) => (
                <div
                  key={ch.id}
                  className="flex flex-wrap items-center justify-between gap-2.5 rounded-[8px] border border-border bg-muted/25 px-3.5 py-2.5"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[13.5px] font-semibold text-foreground">{ch.name}</span>
                      <Badge variant="default">
                        {ch.type === 'telegram' ? 'Telegram' : 'Webhook'}
                      </Badge>
                      <Badge variant={ch.enabled ? 'success' : 'default'}>
                        {ch.enabled ? '已启用' : '已停用'}
                      </Badge>
                      {ch.has_secret && <Badge variant="default">已配置密钥</Badge>}
                      {ch.needs_reentry && <Badge variant="destructive">密钥需重新录入</Badge>}
                    </div>
                    <div className="tabular-mono mt-0.5 truncate text-[12px] text-muted-foreground">
                      {channelSummary(ch)}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={testCh.isPending || ch.needs_reentry}
                      onClick={() => void handleTestChannel(ch)}
                    >
                      <Send />
                      发送测试消息
                    </Button>
                    <Button variant="outline" size="xs" onClick={() => openEditDialog(ch)}>
                      <Pencil />
                      编辑
                    </Button>
                    <Button
                      variant="destructive-outline"
                      size="xs"
                      onClick={() => setDeleting(ch)}
                    >
                      <Trash2 />
                      删除
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'rules' && (
          <div className="flex flex-col gap-2.5">
            {rulesQ.isLoading ? (
              <div className="flex flex-col gap-2">
                <Skeleton className="h-12 w-full" />
                <Skeleton className="h-12 w-full" />
                <Skeleton className="h-12 w-full" />
              </div>
            ) : rulesQ.isError ? (
              <ErrorState
                title="加载事件规则失败"
                message={getErrMsg(rulesQ.error, '请稍后重试')}
                onRetry={() => void rulesQ.refetch()}
              />
            ) : (
              rules.map((rule) => (
                <RuleRow
                  key={rule.event_type}
                  rule={rule}
                  channels={channels}
                  saving={updateRule.isPending}
                  onSave={async (payload) => {
                    try {
                      await updateRule.mutateAsync({
                        eventType: rule.event_type,
                        req: payload,
                      })
                      toast.success(`已保存规则：${rule.label}`)
                    } catch (err) {
                      toast.error(getErrMsg(err, '保存规则失败'))
                    }
                  }}
                />
              ))
            )}
          </div>
        )}

        {tab === 'deliveries' && (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  ariaLabel="筛选状态"
                  value={delivStatus}
                  onChange={(v) => {
                    setDelivStatus(v)
                    setDelivOffset(0)
                  }}
                  options={[
                    { value: '', label: '全部状态' },
                    { value: 'sent', label: '成功' },
                    { value: 'failed', label: '失败' },
                  ]}
                  className="w-[120px]"
                />
                <Select
                  ariaLabel="筛选事件类型"
                  value={delivEvent}
                  onChange={(v) => {
                    setDelivEvent(v)
                    setDelivOffset(0)
                  }}
                  options={[
                    { value: '', label: '全部事件' },
                    { value: 'test', label: '测试消息' },
                    ...rules.map((r) => ({ value: r.event_type, label: r.label })),
                  ]}
                  className="w-[190px]"
                />
              </div>
              <Button
                variant="outline"
                size="xs"
                onClick={() => void deliveriesQ.refetch()}
                disabled={deliveriesQ.isFetching}
              >
                <RefreshCw className={deliveriesQ.isFetching ? 'animate-spin' : ''} />
                刷新
              </Button>
            </div>

            {deliveriesQ.isLoading ? (
              <div className="flex flex-col gap-2">
                <Skeleton className="h-12 w-full" />
                <Skeleton className="h-12 w-full" />
              </div>
            ) : deliveriesQ.isError ? (
              <ErrorState
                title="加载发送历史失败"
                message={getErrMsg(deliveriesQ.error, '请稍后重试')}
                onRetry={() => void deliveriesQ.refetch()}
              />
            ) : (deliveriesQ.data?.deliveries.length ?? 0) === 0 ? (
              <div className="rounded-[8px] border border-dashed border-border py-8 text-center text-[13px] text-muted-foreground">
                暂无发送历史记录
              </div>
            ) : (
              <>
                <div className="overflow-x-auto rounded-[8px] border border-border">
                  <table className="w-full border-collapse text-left text-[12.5px]">
                    <thead>
                      <tr className="border-b border-border bg-muted/40 text-muted-foreground">
                        <th className="px-3 py-2 font-medium">时间</th>
                        <th className="px-3 py-2 font-medium">事件</th>
                        <th className="px-3 py-2 font-medium">对象</th>
                        <th className="px-3 py-2 font-medium">渠道</th>
                        <th className="px-3 py-2 font-medium">状态</th>
                        <th className="px-3 py-2 font-medium">内容 / 错误</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(deliveriesQ.data?.deliveries ?? []).map((d) => (
                        <tr key={d.id} className="border-b border-border/60 last:border-b-0">
                          <td className="tabular-mono whitespace-nowrap px-3 py-2 text-muted-foreground">
                            {fmtTime(d.created_at, 'full')}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 font-medium text-foreground">
                            {d.event_type}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 text-foreground">
                            {d.subject_name || d.subject_id || '—'}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 text-muted-foreground">
                            {d.channel_name} ({d.channel_type})
                          </td>
                          <td className="whitespace-nowrap px-3 py-2">
                            <Badge variant={d.status === 'sent' ? 'success' : 'destructive'}>
                              {d.status === 'sent' ? '成功' : '失败'}
                              {d.attempts > 1 ? ` ×${d.attempts}` : ''}
                            </Badge>
                          </td>
                          <td className="max-w-[320px] truncate px-3 py-2 text-muted-foreground">
                            <span title={d.error || d.message}>{d.error || d.message}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {(deliveriesQ.data?.total ?? 0) > delivLimit && (
                  <div className="flex items-center justify-between text-[12px] text-muted-foreground">
                    <span>
                      共 {deliveriesQ.data?.total ?? 0} 条，当前第{' '}
                      {Math.floor(delivOffset / delivLimit) + 1} 页
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={delivOffset === 0}
                        onClick={() => setDelivOffset(Math.max(0, delivOffset - delivLimit))}
                      >
                        上一页
                      </Button>
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={delivOffset + delivLimit >= (deliveriesQ.data?.total ?? 0)}
                        onClick={() => setDelivOffset(delivOffset + delivLimit)}
                      >
                        下一页
                      </Button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </CardContent>

      <Dialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        title={editing ? '编辑通知渠道' : '新增通知渠道'}
        description="凭据（Bot Token / Webhook Secret）将加密存储，保存后仅脱敏显示"
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => setDialogOpen(false)}>
              取消
            </Button>
            <Button
              size="sm"
              disabled={createCh.isPending || updateCh.isPending}
              onClick={() => void handleSaveChannel()}
            >
              {createCh.isPending || updateCh.isPending ? '保存中...' : '保存'}
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="alert-ch-name">渠道名称</Label>
            <Input
              id="alert-ch-name"
              placeholder="例如：运维 Telegram / 飞书 Webhook"
              value={chName}
              onChange={(e) => setChName(e.target.value)}
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <Label>渠道类型</Label>
            <Select
              ariaLabel="渠道类型"
              value={chType}
              disabled={editing !== null}
              onChange={(v) => setChType(v as AlertChannelType)}
              options={[
                { value: 'webhook', label: '通用 Webhook' },
                { value: 'telegram', label: 'Telegram Bot' },
              ]}
            />
          </div>

          {chType === 'webhook' ? (
            <>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="alert-wh-url">Webhook URL</Label>
                <Input
                  id="alert-wh-url"
                  placeholder="https://example.com/webhook"
                  value={whURL}
                  onChange={(e) => setWhURL(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="alert-wh-secret">
                  签名密钥 Secret（可选，用于 HMAC-SHA256 头 X-ZProxy-Signature）
                </Label>
                <Input
                  id="alert-wh-secret"
                  type="password"
                  placeholder={editing?.has_secret ? '留空保持原密钥不变' : '可选'}
                  value={chSecret}
                  onChange={(e) => setChSecret(e.target.value)}
                />
                {editing?.has_secret && (
                  <label className="flex items-center gap-2 text-[12px] text-muted-foreground">
                    <input
                      type="checkbox"
                      checked={clearSecret}
                      onChange={(e) => setClearSecret(e.target.checked)}
                    />
                    清除现有签名密钥
                  </label>
                )}
              </div>
            </>
          ) : (
            <>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="alert-tg-chat">Chat ID（多个用逗号分隔）</Label>
                <Input
                  id="alert-tg-chat"
                  placeholder="例如：-1001234567890"
                  value={tgChatID}
                  onChange={(e) => setTgChatID(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="alert-tg-token">Bot Token</Label>
                <Input
                  id="alert-tg-token"
                  type="password"
                  placeholder={editing?.has_secret ? '留空保持原 Token 不变' : '123456:ABC-DEF...'}
                  value={chSecret}
                  onChange={(e) => setChSecret(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="alert-tg-base">自定义 API Base URL（可选，默认官方 API）</Label>
                <Input
                  id="alert-tg-base"
                  placeholder="https://api.telegram.org"
                  value={tgAPIBase}
                  onChange={(e) => setTgAPIBase(e.target.value)}
                />
              </div>
            </>
          )}

          <label className="flex items-center gap-2 text-[13px] text-foreground">
            <input
              type="checkbox"
              checked={chEnabled}
              onChange={(e) => setChEnabled(e.target.checked)}
            />
            启用该渠道
          </label>
        </div>
      </Dialog>

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(v) => {
          if (!v) setDeleting(null)
        }}
        title="删除通知渠道"
        description={deleting ? `确认删除通知渠道「${deleting.name}」吗？` : ''}
        confirmLabel="确认删除"
        destructive
        loading={deleteCh.isPending}
        onConfirm={() => void handleConfirmDelete()}
      />
    </Card>
  )
}

function RuleRow({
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
  }) => Promise<void>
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

  useEffect(() => {
    setEnabled(rule.enabled)
    setCooldown(String(rule.cooldown_minutes))
    setChannelIDs(rule.channel_ids)
    setMinutes(String(rule.threshold?.minutes ?? 3))
    setDays(String(rule.threshold?.days ?? 3))
    setConsecutive(String(rule.threshold?.consecutive ?? 3))
    setPercentsText(
      Array.isArray(rule.threshold?.percents)
        ? (rule.threshold.percents as number[]).join(', ')
        : '80, 100',
    )
    setFailCount(String(rule.threshold?.count ?? 5))
    setFailWindow(String(rule.threshold?.window_minutes ?? 10))
  }, [rule])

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
          </div>
          <p className="mt-0.5 text-[12px] text-muted-foreground">{rule.description}</p>
        </div>
        <Button
          variant="outline"
          size="xs"
          disabled={saving}
          onClick={() =>
            void onSave({
              enabled,
              channel_ids: channelIDs,
              threshold: buildThreshold(),
              cooldown_minutes: rule.is_recovery ? 0 : Math.max(0, Number(cooldown) || 0),
            })
          }
        >
          保存
        </Button>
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
                  className="inline-flex cursor-pointer items-center gap-1 rounded-[5px] border border-border bg-card px-2 py-0.5 text-[11.5px]"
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
