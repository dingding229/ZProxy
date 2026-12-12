import { useState } from 'react'
import { Bell, Pencil, Plus, Send, Trash2 } from 'lucide-react'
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
} from '@/api/alerts'
import { ApiError } from '@/api/http'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs } from '@/components/ui/tabs'
import { AlertChannelDialog } from './AlertChannelDialog'
import { AlertDeliveriesTab } from './AlertDeliveriesTab'
import { AlertRuleRow } from './AlertRuleRow'

type AlertsTab = 'channels' | 'rules' | 'deliveries'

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
          <Button variant="default" size="sm" onClick={openCreateDialog}>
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
                <AlertRuleRow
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
                      return true
                    } catch (err) {
                      toast.error(getErrMsg(err, '保存规则失败'))
                      return false
                    }
                  }}
                />
              ))
            )}
          </div>
        )}

        {tab === 'deliveries' && (
          <AlertDeliveriesTab
            status={delivStatus}
            event={delivEvent}
            offset={delivOffset}
            limit={delivLimit}
            rules={rules}
            deliveries={deliveriesQ.data?.deliveries ?? []}
            total={deliveriesQ.data?.total ?? 0}
            isLoading={deliveriesQ.isLoading}
            isFetching={deliveriesQ.isFetching}
            isError={deliveriesQ.isError}
            error={deliveriesQ.error}
            onStatusChange={setDelivStatus}
            onEventChange={setDelivEvent}
            onOffsetChange={setDelivOffset}
            onRefetch={() => void deliveriesQ.refetch()}
          />
        )}
      </CardContent>

      <AlertChannelDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        editing={editing}
        chName={chName}
        onChNameChange={setChName}
        chType={chType}
        onChTypeChange={setChType}
        chEnabled={chEnabled}
        onChEnabledChange={setChEnabled}
        whURL={whURL}
        onWhURLChange={setWhURL}
        tgChatID={tgChatID}
        onTgChatIDChange={setTgChatID}
        tgAPIBase={tgAPIBase}
        onTgAPIBaseChange={setTgAPIBase}
        chSecret={chSecret}
        onChSecretChange={setChSecret}
        clearSecret={clearSecret}
        onClearSecretChange={setClearSecret}
        saving={createCh.isPending || updateCh.isPending}
        onSave={() => void handleSaveChannel()}
      />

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
