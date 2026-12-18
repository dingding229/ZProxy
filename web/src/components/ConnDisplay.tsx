import type { ReactNode } from 'react'
import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { listUserAccess } from '@/api/users'
import type { AggregatedConn, ConnInfo, ConnTargetGroup, Inbound } from '@/api/types'
import { infrastructureLabel, liveTargetSummary, pathLabel, recentTargets } from '@/lib/connDisplay'
import { fmtBytes, fmtDuration, fmtTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Tooltip } from '@/components/ui/tooltip'
import { EllipsisCell, Table, TableCell } from '@/components/ui/table'

export function ConnTable({ children }: { children: ReactNode }) {
  return (
    <div className="@container hidden md:block">
      <Table className="table-fixed [&_td]:px-2 [&_th]:px-2 [&_td:last-child]:pr-3 [&_th:last-child]:pr-3">
        {children}
      </Table>
    </div>
  )
}

export function ConnPath({ conn }: { conn: AggregatedConn }) {
  const label = pathLabel(conn)
  if (!label) return null
  return (
    <Tooltip className="flex min-w-0 max-w-full" contentClassName="break-all" content={label} side="top">
      <span tabIndex={0} className="block truncate text-[11px] text-muted-foreground">{label}</span>
    </Tooltip>
  )
}

export function ConnTraffic({ conn, now }: { conn: ConnInfo; now: number }) {
  const duration = fmtDuration(conn.start > 0 ? Math.max(0, now - conn.start) : 0)
  return <>
    <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px] leading-snug">
      <div className="text-[var(--chart-up)]">↑ {fmtBytes(conn.up)}</div>
      <div className="text-[var(--chart-down)]">↓ {fmtBytes(conn.down)}</div>
      <div className="text-muted-foreground @[900px]:hidden">{duration}</div>
    </TableCell>
    <TableCell className="tabular-mono hidden text-right text-[12px] @[900px]:table-cell">{duration}</TableCell>
  </>
}

export function ConnDestination({ conn, node, inbound, online, groups }: {
  conn: ConnInfo; node: number; inbound?: Inbound; online?: boolean; groups?: ConnTargetGroup[]
}) {
  const [open, setOpen] = useState(false)
  if (conn.destination) return <EllipsisCell text={conn.destination} className="tabular-mono" />
  if (!conn.user_id || conn.is_forward || (inbound ? inbound.protocol !== 'snell' : !conn.id.startsWith('snell-'))) return <>—</>
  return <div className="flex min-w-0 flex-col items-start gap-1">
    <LiveTargets conn={conn} node={node} groups={groups} />
    <Button variant="outline" size="xs" className="self-start" aria-haspopup="dialog" onClick={() => setOpen(true)}>最近目标</Button>
    {open && <Dialog open onOpenChange={setOpen} title="最近目标"
      description="Snell 加密，无法对应到单条连接；以下为该用户最近访问的目标"
      footer={<Link to="/users/$userId" params={{ userId: String(conn.user_id) }} search={{ tab: 'access' }}
        className="text-primary-ink hover:underline" onClick={() => setOpen(false)}>查看用户访问记录 →</Link>}>
      {online === false ? '服务器离线，暂时无法查询' : inbound?.access_log === false ? '该入站未开启访问日志' :
        <Targets user={conn.user_id} node={node} tag={conn.inbound_tag} />}
    </Dialog>}
  </div>
}

function LiveTargets({ conn, node, groups }: { conn: ConnInfo; node: number; groups?: ConnTargetGroup[] }) {
  const [open, setOpen] = useState(false)
  const { items, label, shared, extra } = liveTargetSummary(conn, node, groups)
  const now = Math.floor(Date.now() / 1000)
  if (!items.length && !open) return <span className="text-xs text-muted-foreground">{label}</span>
  const hint = shared ? '同一用户的多条连接共用，无法区分属于哪一条' : '该用户在此入站当前仅有一条访客连接，以下为进程的活动目标。'
  return <>
    <button type="button" aria-haspopup="dialog" onClick={() => setOpen(true)}
      title={shared ? hint : items[0]?.destination}
      className="flex max-w-full min-w-0 cursor-pointer items-center gap-1 text-left text-xs text-primary-ink hover:underline">
      <span className={shared ? 'break-words' : 'truncate'}>{label}</span>
      {extra > 0 && <span className="shrink-0">+{extra}</span>}
      {conn.targets_truncated && <span className="shrink-0" aria-label="目标列表不完整">…</span>}
    </button>
    {open && <Dialog open onOpenChange={setOpen} title={`当前目标（${items.length}）`} description={hint}>
      {conn.targets_truncated && <p className="mb-2 text-xs text-muted-foreground">服务器采集不完整或已达展示上限，仅列出部分目标。</p>}
      {!items.length && <p>{label}</p>}
      <ul className="divide-y divide-border">
        {items.map((t, i) => (
          <li key={`${t.destination}:${i}`} className="space-y-1 py-2 text-xs">
            {t.domain && <div className="break-all font-medium">{t.domain}</div>}
            <div className="tabular-mono break-all">{t.network.toUpperCase()} · {t.destination}</div>
            <div className="flex flex-wrap gap-x-3 text-muted-foreground">
              <span>持续 {t.start ? fmtDuration(Math.max(0, now - t.start)) : '—'}</span>
              <span>↑ {fmtBytes(t.up)}</span><span>↓ {fmtBytes(t.down)}</span>
            </div>
          </li>
        ))}
      </ul>
    </Dialog>}
  </>
}

function Targets({ user, node, tag }: { user: number; node: number; tag: string }) {
  const q = useQuery({
    queryKey: ['conn-targets', user, node],
    queryFn: () => listUserAccess(user, { node_id: node, group_by: 'none', limit: 1000 }),
    staleTime: 30_000, retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
  })
  if (q.isPending) return <>正在加载访问记录…</>
  if (q.isError || q.data.partial_nodes.includes(node)) return <div className="flex items-center gap-2">
    {q.isError ? '访问记录加载失败' : '服务器离线或未响应'}
    <Button size="xs" variant="outline" disabled={q.isFetching} onClick={() => void q.refetch()}>重试</Button>
  </div>
  const items = recentTargets(q.data.entries, node, tag)
  return <div className="space-y-3 text-[13px]">
    <p className="text-xs text-muted-foreground">从该服务器最近 {q.data.entries.length} 条记录中按入站筛选，次数仅统计这些记录。</p>
    {!items.length ? '该入站暂无访问记录' : <div className="grid grid-cols-[minmax(0,1fr)_auto_auto] gap-x-3 gap-y-2">
      <strong>目标</strong><strong>最近时间</strong><strong>次数</strong>
      {items.map(item => <div key={item.target} className="contents">
        <span className="break-all">{item.target}</span><span className="text-xs">{fmtTime(item.last)}</span><span>{item.count}</span>
      </div>)}
    </div>}
  </div>
}

export function ConnSource({ conn, children }: { conn: ConnInfo; children?: ReactNode }) {
  const label = infrastructureLabel(conn)
  return <>
    {label ? (
      <Tooltip className="flex max-w-full min-w-0" contentClassName="break-words [overflow-wrap:anywhere]"
        content={`${label}。未能对应到真实访客：例如该中转服务器刚升级 Agent，升级前建立的连接由旧进程继续转发，默认最长 10 分钟后结束；或经过未安装 Agent 的外部服务器。`}>
        <span tabIndex={0} className="block min-w-0 cursor-help truncate text-xs text-muted-foreground">{label}</span>
      </Tooltip>
    ) : children}
    {conn.draining && <span className="block text-[11px] text-muted-foreground" title="升级前的连接仍由旧 Agent 转发，可正常断开">升级排空中</span>}
  </>
}
