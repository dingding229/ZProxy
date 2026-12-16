import { useMemo, useState } from 'react'
import { Bell, RefreshCw } from 'lucide-react'
import { useEvents, type SystemEvent } from '@/api/plans'
import { useUsers } from '@/api/users'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { EllipsisCell, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

const EVENT_TYPE_META: Record<
  string,
  { label: string; variant: 'default' | 'warning' | 'destructive' | 'info' | 'success' }
> = {
  'plan.quota_80': { label: '套餐流量达 80%', variant: 'warning' },
  'plan.quota_100': { label: '套餐流量用尽', variant: 'destructive' },
  'plan.expiring_soon': { label: '套餐即将到期', variant: 'warning' },
  'plan.expired': { label: '套餐已到期', variant: 'destructive' },
  'plan.status_changed': { label: '套餐状态变更', variant: 'info' },
  'sub.ip_banned': { label: '订阅防暴力封禁', variant: 'destructive' },
  'node.quota_80': { label: '服务器流量达 80%', variant: 'warning' },
  'node.quota_100': { label: '服务器流量用尽', variant: 'destructive' },
  'node.quota_exceeded': { label: '服务器额度超额', variant: 'destructive' },
  'node.quota_reset': { label: '服务器额度重置', variant: 'info' },
  cloudflare_ips_updated: { label: 'Cloudflare 回源网段更新', variant: 'info' },
  'node.quota_period_adjusted': { label: '服务器周期已调整', variant: 'info' },
  'ip_block.auto_ban': { label: 'IP 自动屏蔽', variant: 'destructive' },
  'inbound.cert_skipped': { label: '入站证书异常跳过', variant: 'warning' },
  'agent_release.downloaded': { label: '下载 Agent 发行包', variant: 'info' },
  'agent_release.verify_failed': { label: 'Agent 发行包验签失败', variant: 'destructive' },
}

const EVENT_TYPE_OPTIONS = [
  { value: '', label: '全部事件类型' },
  ...Object.entries(EVENT_TYPE_META).map(([value, meta]) => ({ value, label: meta.label })),
]

function summarizePayload(payload: Record<string, unknown>): string {
  const entries = Object.entries(payload ?? {})
  if (!entries.length) return '—'
  return entries
    .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
    .join(' · ')
}

export function EventsTab() {
  const [eventType, setEventType] = useState('')
  const [filterUserId, setFilterUserId] = useState('')
  const [limit, setLimit] = useState(50)

  const usersQ = useUsers()
  const users = useMemo(() => usersQ.data?.users ?? [], [usersQ.data?.users])
  const userNameMap = useMemo(() => new Map(users.map((u) => [u.id, u.name])), [users])

  const eventsQ = useEvents({
    type: eventType || undefined,
    user_id: filterUserId ? Number(filterUserId) : undefined,
    limit,
    offset: 0,
  })

  const events = eventsQ.data?.events ?? []
  const total = eventsQ.data?.total ?? 0

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={eventType}
            onChange={(v) => {
              setEventType(v)
              setLimit(50)
            }}
            options={EVENT_TYPE_OPTIONS}
            className="w-44"
          />
          <Select
            value={filterUserId}
            onChange={(v) => {
              setFilterUserId(v)
              setLimit(50)
            }}
            options={[
              { value: '', label: '全部用户' },
              ...users.map((u) => ({ value: String(u.id), label: u.name })),
            ]}
            className="w-40"
          />
        </div>
        <div className="flex items-center gap-2">
          <span className="tabular-mono text-[12px] text-muted-foreground">共 {total} 条事件</span>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void eventsQ.refetch()}
            disabled={eventsQ.isFetching}
          >
            <RefreshCw className={eventsQ.isFetching ? 'animate-spin' : ''} />
            刷新
          </Button>
        </div>
      </div>

      {eventsQ.isLoading && events.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </CardContent>
        </Card>
      ) : eventsQ.isError ? (
        <ErrorState
          title="加载系统事件失败"
          message={eventsQ.error instanceof Error ? eventsQ.error.message : '请稍后重试'}
          onRetry={() => void eventsQ.refetch()}
        />
      ) : events.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Bell />}
              title="暂无系统事件"
              description="套餐额度达到 80%/100%、即将到期、状态变更或订阅防暴力封禁时将自动记录在此。"
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>时间</TableHead>
                  <TableHead>事件类型</TableHead>
                  <TableHead>关联用户</TableHead>
                  <TableHead>详情</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.map((ev: SystemEvent) => {
                  const meta = EVENT_TYPE_META[ev.type] ?? { label: ev.type, variant: 'default' as const }
                  const userLabel =
                    ev.user_id > 0 ? userNameMap.get(ev.user_id) ?? `用户 #${ev.user_id}` : '—'
                  return (
                    <TableRow key={ev.id}>
                      <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                        {fmtTime(ev.created_at, 'full')}
                      </TableCell>
                      <TableCell className="max-w-[200px] overflow-hidden whitespace-nowrap">
                        <Badge
                          variant={meta.variant}
                          title={meta.label !== ev.type ? `${meta.label} (${ev.type})` : ev.type}
                          className="max-w-full overflow-hidden"
                        >
                          <span className="truncate">{meta.label}</span>
                        </Badge>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-medium">{userLabel}</TableCell>
                      <TableCell>
                        <EllipsisCell
                          text={summarizePayload(ev.payload)}
                          className="tabular-mono max-w-[420px] text-[12px] text-muted-foreground"
                        />
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
            {events.map((ev) => {
              const meta = EVENT_TYPE_META[ev.type] ?? { label: ev.type, variant: 'default' as const }
              const userLabel =
                ev.user_id > 0 ? userNameMap.get(ev.user_id) ?? `用户 #${ev.user_id}` : ''
              return (
                <div key={ev.id} className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3">
                  <div className="flex items-center justify-between gap-2">
                    <Badge variant={meta.variant}>{meta.label}</Badge>
                    <span className="tabular-mono text-[11px] text-muted-foreground">
                      {fmtTime(ev.created_at, 'full')}
                    </span>
                  </div>
                  {userLabel && <div className="text-[12px] font-medium text-foreground">{userLabel}</div>}
                  <div className="tabular-mono truncate text-[11px] text-muted-foreground">
                    {summarizePayload(ev.payload)}
                  </div>
                </div>
              )
            })}
          </div>

          {events.length < total && (
            <div className="border-t border-border p-3 text-center">
              <Button variant="outline" size="sm" onClick={() => setLimit((v) => v + 50)}>
                加载更多
              </Button>
            </div>
          )}
        </Card>
      )}
    </div>
  )
}
