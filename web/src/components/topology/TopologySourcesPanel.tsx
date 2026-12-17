import { useMemo, useState } from 'react'
import { X } from 'lucide-react'
import type {
  TopologyLink,
  TopologyServer,
  TopologySourcesResponse,
  TopologySourceUser,
} from '@/api/topology'
import type { MergedTopologyEdge, TopologySelection } from '@/lib/topology/types'
import { aggregateSourcesByRegion, fmtBpsFull, fmtBpsShort } from '@/lib/topology/graph'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'
import { CountryFlagIcon } from './TopologyBadges'

interface TopologySourcesPanelProps {
  data: TopologySourcesResponse | undefined
  isLoading: boolean
  error: string | null
  mode: 'user' | 'region'
  onModeChange: (mode: 'user' | 'region') => void
  selected: TopologySelection | null
  srvMap: Map<number, TopologyServer>
  allMergedEdges: MergedTopologyEdge[]
  allLinks: TopologyLink[]
  onSelectUser: (userId: number) => void
  onHoverUser: (userId: number | null) => void
  onClearFilter: () => void
  maxHeightPx: number
}

function userSubDescription(
  u: TopologySourceUser,
  srvMap: Map<number, TopologyServer>,
): { cc: string; prefix?: string; ip?: string; suffix?: string; text: string } {
  const ambigRoute = u.routes.find((r) => r.ambiguous && r.first_server_id != null)
  if (ambigRoute && ambigRoute.first_server_id != null) {
    const relaySrv = srvMap.get(ambigRoute.first_server_id)
    if (relaySrv) {
      return { cc: '', text: `经 ${relaySrv.name} 中转，入口不确定` }
    }
  }
  const main = u.sources[0]
  if (!main) {
    if (u.via === 'ext_entry') return { cc: '', text: '经外部入口，来源 IP 不可见' }
    if (u.via === 'relay') return { cc: '', text: '经中转，来源 IP 未知' }
    return { cc: '', text: '直连' }
  }
  if (main.kind === 'hidden_ext') return { cc: '', text: '经外部入口，来源 IP 不可见' }
  if (main.kind === 'unknown_relay') return { cc: '', text: '经中转，来源 IP 未知' }
  const extraCount = u.sources.length > 1 ? ` 等 ${u.sources.length} 个` : ''
  const loc = main.region || main.country_code || ''
  if ((main.kind === 'live' || main.kind === 'recent') && main.ip) {
    const prefix = loc ? `${loc} · ` : ''
    const suffix = extraCount
    return { cc: main.country_code, prefix, ip: main.ip, suffix, text: `${prefix}${main.ip}${suffix}` }
  }
  if (main.kind === 'recent') {
    return { cc: main.country_code, text: `${loc || '未知'} · 最近来源${extraCount}` }
  }
  const fallbackLoc = loc || '未知'
  return {
    cc: main.country_code,
    text: main.isp ? `${fallbackLoc} · ${main.isp}${extraCount}` : `${fallbackLoc}${extraCount}`,
  }
}

export function TopologySourcesPanel({
  data,
  isLoading,
  error,
  mode,
  onModeChange,
  selected,
  srvMap,
  allMergedEdges,
  allLinks,
  onSelectUser,
  onHoverUser,
  onClearFilter,
  maxHeightPx,
}: TopologySourcesPanelProps) {
  const [expandOthers, setExpandOthers] = useState(false)

  const { filteredUsers, filterLabel } = useMemo(() => {
    const users = data?.users ?? []
    if (selected?.kind === 'server') {
      const srv = srvMap.get(selected.serverId)
      const relLinkIds = new Set(
        allLinks
          .filter((l) => l.from.server_id === selected.serverId || l.to.server_id === selected.serverId)
          .map((l) => l.id),
      )
      const matched = users.filter((u) =>
        u.routes.some(
          (r) =>
            r.first_server_id === selected.serverId ||
            r.landing_server_id === selected.serverId ||
            r.link_ids.some((lid) => relLinkIds.has(lid)),
        ),
      )
      return { filteredUsers: matched, filterLabel: srv ? srv.name : `服务器 #${selected.serverId}` }
    }
    if (selected?.kind === 'edge') {
      const eg = allMergedEdges.find((e) => e.key === selected.edgeKey)
      if (eg) {
        const lSet = new Set(eg.links.map((l) => l.id))
        const matched = users.filter((u) =>
          u.routes.some(
            (r) =>
              r.link_ids.some((lid) => lSet.has(lid)) ||
              (r.ambiguous &&
                (r.first_server_id === eg.fromServerId || r.landing_server_id === eg.toServerId)),
          ),
        )
        return { filteredUsers: matched, filterLabel: eg.primary.name }
      }
    }
    return { filteredUsers: users, filterLabel: '' }
  }, [data?.users, selected, srvMap, allLinks, allMergedEdges])

  const sortedUsers = useMemo(
    () =>
      [...filteredUsers].sort(
        (a, b) => (b.bps ?? -1) - (a.bps ?? -1) || b.connections - a.connections,
      ),
    [filteredUsers],
  )

  const regions = useMemo(() => aggregateSourcesByRegion(filteredUsers), [filteredUsers])

  const totalConns = useMemo(
    () => filteredUsers.reduce((acc, u) => acc + u.connections, 0),
    [filteredUsers],
  )
  const totalBps = useMemo(() => {
    let any = false
    let sum = 0
    for (const u of filteredUsers) {
      if (u.bps != null) {
        any = true
        sum += u.bps
      }
    }
    return any ? sum : null
  }, [filteredUsers])

  const visibleUsers =
    sortedUsers.length > 10 && !expandOthers ? sortedUsers.slice(0, 10) : sortedUsers
  const restUsers = sortedUsers.length > 10 ? sortedUsers.slice(10) : []
  const restConns = restUsers.reduce((acc, u) => acc + u.connections, 0)
  const restBps = restUsers.some((u) => u.bps != null)
    ? restUsers.reduce((acc, u) => acc + (u.bps ?? 0), 0)
    : null

  return (
    <aside
      aria-label="访客来源列表"
      data-testid="topology-sources-panel"
      style={{ maxHeight: `${maxHeightPx}px` }}
      className="flex w-[236px] shrink-0 flex-col border-r border-border bg-card"
    >
      <div className="flex flex-col gap-1.5 border-b border-border bg-muted px-2.5 py-2">
        <div className="flex items-center justify-between gap-1.5">
          <strong className="text-[12.5px] font-semibold text-foreground">访客来源</strong>
          <div className="inline-flex rounded-[6px] border border-border bg-card p-0.5">
            <button
              type="button"
              onClick={() => onModeChange('user')}
              className={cn(
                'rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium transition-colors cursor-pointer',
                mode === 'user'
                  ? 'bg-primary-soft font-semibold text-primary-ink'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              按用户
            </button>
            <button
              type="button"
              onClick={() => onModeChange('region')}
              className={cn(
                'rounded-[4px] px-2 py-0.5 text-[11.5px] font-medium transition-colors cursor-pointer',
                mode === 'region'
                  ? 'bg-primary-soft font-semibold text-primary-ink'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              按地区
            </button>
          </div>
        </div>

        <div className="tabular-mono flex items-center justify-between text-[11.5px] text-muted-foreground">
          <span>合计 {totalConns.toLocaleString('en-US')} 连接</span>
          <span>{fmtBpsFull(totalBps)}</span>
        </div>

        {data && data.partial_nodes.length > 0 && (
          <Badge variant="warning" className="w-fit px-1.5 py-0 text-[10.5px]">
            数据不完整（{data.partial_nodes.length} 台未返回）
          </Badge>
        )}

        {filterLabel && (
          <div
            data-testid="sources-filter-tag"
            className="flex items-center justify-between gap-1 rounded-[6px] border border-primary-border bg-primary-soft px-2 py-1 text-[11.5px] text-primary-ink"
          >
            <span className="truncate">已按 {filterLabel} 筛选</span>
            <button
              type="button"
              onClick={onClearFilter}
              aria-label="清除用户筛选"
              className="shrink-0 cursor-pointer hover:opacity-80"
            >
              <X className="size-3.5" />
            </button>
          </div>
        )}
      </div>

      <div className="flex flex-1 flex-col overflow-y-auto">
        {isLoading && !data ? (
          <div className="flex flex-col gap-2 p-2.5">
            {[0, 1, 2, 3, 4].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : error && !data ? (
          <div className="px-3 py-5 text-center text-[12px] text-destructive">
            加载访客来源失败：{error}
          </div>
        ) : filteredUsers.length === 0 ? (
          <div className="px-3 py-6 text-center text-[12px] text-muted-foreground">
            当前没有在线用户
          </div>
        ) : mode === 'region' ? (
          regions.map((r) => (
            <div
              key={r.key}
              className="flex flex-col gap-0.5 border-b border-border px-2.5 py-2 last:border-b-0"
            >
              <div className="flex items-center justify-between gap-1.5 text-[12.5px] leading-snug">
                <span className="inline-flex min-w-0 items-center gap-1.5 font-semibold text-foreground">
                  <CountryFlagIcon code={r.countryCode} />
                  <span className="truncate">{r.regionLabel}</span>
                </span>
                <span className="tabular-mono shrink-0 font-semibold text-foreground">
                  {fmtBpsShort(r.bps)}
                </span>
              </div>
              <div className="flex items-center justify-between gap-1.5 text-[11.5px] leading-snug text-muted-foreground">
                <span>{r.userIds.length} 位用户</span>
                <span className="tabular-mono">{r.connections.toLocaleString('en-US')} 连接</span>
              </div>
            </div>
          ))
        ) : (
          <>
            {visibleUsers.map((u) => {
              const sub = userSubDescription(u, srvMap)
              const isAct = selected?.kind === 'user' && selected.userId === u.user_id
              return (
                <button
                  key={u.user_id}
                  type="button"
                  data-testid={`source-user-${u.user_id}`}
                  onClick={() => onSelectUser(u.user_id)}
                  onMouseEnter={() => onHoverUser(u.user_id)}
                  onMouseLeave={() => onHoverUser(null)}
                  className={cn(
                    'flex w-full flex-col gap-0.5 border-b border-border px-2.5 py-2 text-left transition-colors last:border-b-0 cursor-pointer',
                    isAct
                      ? 'bg-primary-soft shadow-[inset_3px_0_0_var(--primary)]'
                      : 'hover:bg-accent',
                  )}
                >
                  <div className="flex items-center justify-between gap-1.5 text-[12.5px] leading-snug">
                    <strong className="truncate font-semibold text-foreground">{u.username}</strong>
                    <span className="tabular-mono shrink-0 font-semibold text-foreground">
                      {fmtBpsShort(u.bps)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-1.5 text-[11.5px] leading-snug text-muted-foreground">
                    <span
                      className="inline-flex min-w-0 items-center gap-1"
                      title={sub.text}
                    >
                      <CountryFlagIcon code={sub.cc} />
                      {sub.ip ? (
                        <span className="flex min-w-0 flex-wrap items-center gap-x-1">
                          {sub.prefix && <span className="max-w-full truncate">{sub.prefix.replace(/ · $/, '')}</span>}
                          <span className="tabular-mono min-w-0 [overflow-wrap:anywhere]">{sub.ip}</span>
                          {sub.suffix && <span>{sub.suffix}</span>}
                        </span>
                      ) : (
                        <span className="truncate">{sub.text}</span>
                      )}
                    </span>
                    <span className="tabular-mono shrink-0">
                      {u.connections != null ? `${u.connections.toLocaleString('en-US')} 连接` : '—'}
                    </span>
                  </div>
                </button>
              )
            })}
            {restUsers.length > 0 && (
              <button
                type="button"
                onClick={() => setExpandOthers((v) => !v)}
                className="flex w-full flex-col gap-0.5 border-t border-border bg-muted px-2.5 py-2 text-left hover:bg-accent cursor-pointer"
              >
                <div className="flex items-center justify-between text-[12px] font-semibold text-primary-ink">
                  <span>{expandOthers ? '收起其他用户 ▴' : `其他 ${restUsers.length} 个用户 ▾`}</span>
                  <span className="tabular-mono">{fmtBpsShort(restBps)}</span>
                </div>
                <div className="flex items-center justify-between text-[11.5px] text-muted-foreground">
                  <span>点击{expandOthers ? '折叠' : '查看全部'}</span>
                  <span className="tabular-mono">{restConns.toLocaleString('en-US')} 连接</span>
                </div>
              </button>
            )}
          </>
        )}
      </div>
    </aside>
  )
}
