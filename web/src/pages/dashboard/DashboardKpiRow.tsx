import { RAW_SESSION_HINT } from '@/lib/nodeStatus'
import { Link } from '@tanstack/react-router'
import type { StatsOverviewResponse } from '@/api/types'
import { computeComparisonDelta, type TightestQuotaNode } from '@/lib/dashboard'
import { fmtBytes, fmtRate } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { KpiCard } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'

export function DashboardKpiRow({
  totalNodes,
  onlineCount,
  offlineCount,
  pendingCount,
  totalRxBps,
  totalTxBps,
  totalConns,
  overview,
  overviewLoading,
  tightestQuota,
}: {
  totalNodes: number
  onlineCount: number
  offlineCount: number
  pendingCount: number
  totalRxBps: number
  totalTxBps: number
  totalConns: number
  overview: StatsOverviewResponse | undefined
  overviewLoading: boolean
  tightestQuota: TightestQuotaNode | null
}) {
  const todayTotal = overview ? overview.today.up + overview.today.down : 0
  const monthTotal = overview ? overview.month.up + overview.month.down : 0
  const yestTotal = overview?.yesterday_same_time
    ? overview.yesterday_same_time.up + overview.yesterday_same_time.down
    : null
  const lastMonthTotal = overview?.last_month_same_time
    ? overview.last_month_same_time.up + overview.last_month_same_time.down
    : null

  const todayDelta = overview ? computeComparisonDelta(todayTotal, yestTotal) : null
  const monthDelta = overview ? computeComparisonDelta(monthTotal, lastMonthTotal) : null

  const renderDeltaBadge = (delta: ReturnType<typeof computeComparisonDelta>, title: string) => {
    if (!delta) {
      return (
        <Badge variant="default" title={title}>
          —
        </Badge>
      )
    }
    const variant = delta.direction === 'up' ? 'info' : delta.direction === 'down' ? 'success' : 'default'
    return (
      <Badge variant={variant} title={title}>
        {delta.text}
      </Badge>
    )
  }

  return (
    <div
      data-overview-row="1"
      className="grid grid-cols-2 items-stretch gap-3 md:grid-cols-3 md:gap-4 2xl:grid-cols-6"
    >
      {/* 1. 在线节点 */}
      <KpiCard
        className="h-full justify-between"
        label="在线服务器"
        badge={
          offlineCount > 0 ? (
            <Badge variant="warning">{offlineCount} 离线</Badge>
          ) : pendingCount > 0 ? (
            <Badge variant="default">{pendingCount} 待接入</Badge>
          ) : (
            <Badge variant="success">正常</Badge>
          )
        }
        value={
          <>
            {onlineCount}{' '}
            <span className="text-[14px] font-medium text-muted-foreground">/ {totalNodes}</span>
          </>
        }
        meta={
          <span className="tabular-mono truncate">
            {offlineCount > 0
              ? `${offlineCount} 离线${pendingCount > 0 ? ` · ${pendingCount} 待接入` : ''}`
              : pendingCount > 0
                ? `${pendingCount} 台等待接入`
                : '已接入服务器全部在线'}
          </span>
        }
      />

      {/* 2. 在线用户与活跃连接 */}
      <KpiCard
        className="h-full justify-between"
        label="在线用户与连接"
        badge={
          <Badge variant={overview && overview.online_users > 0 ? 'success' : 'default'}>实时</Badge>
        }
        value={
          overview ? (
            <>
              {overview.online_users}{' '}
              <span className="text-[14px] font-medium text-muted-foreground">
                / {overview.users.length}
              </span>
            </>
          ) : overviewLoading ? (
            <Skeleton className="h-7 w-20" />
          ) : (
            '—'
          )
        }
        meta={<span className="tabular-mono" title={RAW_SESSION_HINT}>{totalConns} 原始会话</span>}
      />

      {/* 3. 实时速率 */}
      <KpiCard
        className="h-full justify-between"
        label="实时速率"
        value={fmtRate(totalRxBps + totalTxBps)}
        meta={
          <>
            <span className="tabular-mono text-chart-up">↑ {fmtRate(totalRxBps)}</span>
            <span className="tabular-mono text-chart-down">↓ {fmtRate(totalTxBps)}</span>
          </>
        }
      />

      {/* 4. 今日流量 */}
      <KpiCard
        className="h-full justify-between"
        label="今日流量"
        badge={renderDeltaBadge(todayDelta, '较昨日同一时刻')}
        value={
          overview ? (
            fmtBytes(todayTotal)
          ) : overviewLoading ? (
            <Skeleton className="h-7 w-24" />
          ) : (
            '—'
          )
        }
        meta={
          overview ? (
            <>
              <span className="tabular-mono text-chart-up">↑ {fmtBytes(overview.today.up)}</span>
              <span className="tabular-mono text-chart-down">↓ {fmtBytes(overview.today.down)}</span>
            </>
          ) : (
            <span className="tabular-mono text-muted-foreground">较昨日同期 —</span>
          )
        }
      />

      {/* 5. 本月流量 */}
      <KpiCard
        className="h-full justify-between"
        label="本月流量"
        badge={renderDeltaBadge(monthDelta, '较上月同期')}
        value={
          overview ? (
            fmtBytes(monthTotal)
          ) : overviewLoading ? (
            <Skeleton className="h-7 w-24" />
          ) : (
            '—'
          )
        }
        meta={
          overview ? (
            <>
              <span className="tabular-mono text-chart-up">↑ {fmtBytes(overview.month.up)}</span>
              <span className="tabular-mono text-chart-down">↓ {fmtBytes(overview.month.down)}</span>
            </>
          ) : (
            <span className="tabular-mono text-muted-foreground">较上月同期 —</span>
          )
        }
      />

      {/* 6. 额度最紧张服务器（无额度配置时展示今日峰值速率） */}
      {tightestQuota ? (
        <Link
          to="/nodes/$nodeId"
          params={{ nodeId: String(tightestQuota.id) }}
          className="block h-full text-inherit no-underline hover:no-underline"
        >
          <KpiCard
            className="h-full justify-between transition-colors hover:border-border-strong"
            label="额度最紧张"
            badge={
              <Badge
                variant={
                  tightestQuota.exceeded || tightestQuota.usedPct >= 90
                    ? 'destructive'
                    : tightestQuota.usedPct >= 80
                      ? 'warning'
                      : 'default'
                }
              >
                {tightestQuota.usedPct.toFixed(1)}%
              </Badge>
            }
            value={<span className="block truncate text-[20px]">{tightestQuota.name}</span>}
            meta={
              <span className="tabular-mono truncate">
                {fmtBytes(tightestQuota.usedBytes)} / {fmtBytes(tightestQuota.quotaBytes)}
              </span>
            }
          />
        </Link>
      ) : (
        <KpiCard
          className="h-full justify-between"
          label="今日峰值速率"
          badge={<Badge variant="default">小时峰值</Badge>}
          value={
            overview ? (
              fmtRate(overview.today_peak_bps ?? 0)
            ) : overviewLoading ? (
              <Skeleton className="h-7 w-24" />
            ) : (
              '—'
            )
          }
          meta={<span className="truncate">全网服务器今日最高吞吐</span>}
        />
      )}
    </div>
  )
}
