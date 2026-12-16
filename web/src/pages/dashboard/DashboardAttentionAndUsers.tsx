import { Link } from '@tanstack/react-router'
import { CheckCircle2 } from 'lucide-react'
import { fmtBytes } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { ErrorState } from '@/components/ui/error-state'

export interface AttentionItem {
  key: string
  tone: 'destructive' | 'warning' | 'info' | 'muted'
  title: string
  subtitle: string
  actionLabel: string
  to?: string
  params?: Record<string, string>
  search?: Record<string, string>
  onAction?: () => void
}

export interface TopUserTrafficItem {
  user_id: number
  name: string
  today_up: number
  today_down: number
}

const TONE_BOX: Record<AttentionItem['tone'], string> = {
  destructive: 'border-destructive-border bg-destructive-soft',
  warning: 'border-warning-border bg-warning-soft',
  info: 'border-info-border bg-info-soft',
  muted: 'border-border bg-muted/50',
}

export function DashboardAttentionAndUsers({
  attentionItems,
  issueCount,
  topUsers,
  maxUserToday,
  usersLoading,
  usersError,
  onRetryUsers,
}: {
  attentionItems: AttentionItem[]
  issueCount: number
  topUsers: TopUserTrafficItem[]
  maxUserToday: number
  usersLoading?: boolean
  usersError?: boolean
  onRetryUsers?: () => void
}) {
  const hasOverflowAttention = attentionItems.length > 3

  return (
    <div className="flex h-full flex-col gap-4">
      {/* 待处理事项 */}
      <Card className="flex flex-col" data-card="attention">
        <CardHeader className="pb-3">
          <CardTitle>待处理事项</CardTitle>
          <Badge variant={issueCount > 0 ? 'warning' : 'success'}>
            {issueCount > 0 ? `${issueCount} 项` : '一切正常'}
          </Badge>
        </CardHeader>
        <CardContent className="pt-0">
          {attentionItems.length === 0 ? (
            <div className="flex flex-col gap-2">
              <div className="flex items-center gap-2 rounded-[6px] border border-success-border bg-success-soft px-3 py-2 text-[12.5px] font-medium text-success">
                <CheckCircle2 className="size-4 shrink-0" />
                <span>一切正常，暂无需要处理的告警或更新</span>
              </div>
              <div className="grid grid-cols-3 gap-1.5 text-[11.5px] text-muted-foreground">
                <div className="flex items-center gap-1 rounded-[6px] border border-border bg-muted/40 px-2 py-1.5">
                  <CheckCircle2 className="size-3.5 shrink-0 text-success" />
                  <span className="truncate">服务器在线同步</span>
                </div>
                <div className="flex items-center gap-1 rounded-[6px] border border-border bg-muted/40 px-2 py-1.5">
                  <CheckCircle2 className="size-3.5 shrink-0 text-success" />
                  <span className="truncate">额度与证书正常</span>
                </div>
                <div className="flex items-center gap-1 rounded-[6px] border border-border bg-muted/40 px-2 py-1.5">
                  <CheckCircle2 className="size-3.5 shrink-0 text-success" />
                  <span className="truncate">转发探测正常</span>
                </div>
              </div>
            </div>
          ) : (
            <div className="relative" data-card-content-end>
              <div
                className={`flex flex-col gap-2 ${
                  hasOverflowAttention ? 'max-h-[214px] overflow-y-auto pb-5 pr-0.5' : ''
                }`}
              >
                {attentionItems.map((it) => (
                  <div
                    key={it.key}
                    className={`flex shrink-0 items-center justify-between gap-2.5 rounded-[6px] border px-3 py-2 ${TONE_BOX[it.tone]}`}
                  >
                    <div className="min-w-0">
                      <div
                        className="truncate text-[12.5px] font-semibold text-foreground"
                        title={it.title}
                      >
                        {it.title}
                      </div>
                      <div
                        className="mt-0.5 truncate text-[11.5px] text-foreground-secondary"
                        title={it.subtitle}
                      >
                        {it.subtitle}
                      </div>
                    </div>
                    {it.onAction ? (
                      <button
                        type="button"
                        onClick={it.onAction}
                        className="inline-flex h-[26px] shrink-0 cursor-pointer items-center rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground hover:bg-accent"
                      >
                        {it.actionLabel}
                      </button>
                    ) : it.to ? (
                      <Link
                        to={it.to as '/'}
                        params={it.params as never}
                        search={it.search as never}
                        className="inline-flex h-[26px] shrink-0 items-center rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                      >
                        {it.actionLabel}
                      </Link>
                    ) : null}
                  </div>
                ))}
              </div>
              {hasOverflowAttention && (
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-x-0 bottom-0 h-7 bg-gradient-to-t from-card via-card/85 to-transparent"
                />
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 用户用量 Top（flex-1 撑满右栏剩余高度，与左侧全网流量图底边对齐） */}
      <Card className="flex flex-1 flex-col" data-card="top-users">
        <CardHeader className="pb-3">
          <CardTitle>用户用量 Top</CardTitle>
          <Link
            to="/traffic"
            search={{ tab: 'users' } as never}
            className="shrink-0 whitespace-nowrap text-[12px] text-primary-ink hover:underline"
          >
            查看全部 →
          </Link>
        </CardHeader>
        <CardContent className="flex flex-1 flex-col pt-0">
          {usersLoading ? (
            <div className="flex flex-1 flex-col justify-between gap-2.5">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-9 w-full" />
              ))}
            </div>
          ) : usersError ? (
            <ErrorState title="加载用户用量失败" onRetry={onRetryUsers} />
          ) : topUsers.length === 0 ? (
            <p className="m-0 py-4 text-center text-[13px] text-muted-foreground">
              今日暂无用户流量记录
            </p>
          ) : (
            <div
              className="flex flex-1 flex-col justify-between gap-2.5"
              data-card-content-end
            >
              {topUsers.map((u, idx) => {
                const total = u.today_up + u.today_down
                const pct = (total / maxUserToday) * 100
                return (
                  <Link
                    key={u.user_id}
                    to="/users/$userId"
                    params={{ userId: String(u.user_id) }}
                    className="block rounded-[6px] px-1 py-0.5 text-inherit no-underline transition-colors hover:bg-muted/50 hover:no-underline"
                  >
                    <div className="mb-1 flex items-center justify-between gap-2 text-[12.5px]">
                      <span className="flex min-w-0 items-center gap-1.5">
                        <span className="tabular-mono w-4 shrink-0 text-[11px] text-muted-foreground">
                          {idx + 1}.
                        </span>
                        <span className="truncate font-semibold text-foreground">{u.name}</span>
                      </span>
                      <span className="tabular-mono shrink-0 font-medium text-foreground">
                        {fmtBytes(total)}
                      </span>
                    </div>
                    <Progress value={pct} size="sm" />
                  </Link>
                )
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
