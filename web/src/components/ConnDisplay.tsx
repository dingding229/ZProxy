import type { ReactNode } from 'react'
import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { listUserAccess } from '@/api/users'
import type { AggregatedConn, ConnInfo, Inbound } from '@/api/types'
import { pathLabel, recentTargets } from '@/lib/connDisplay'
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

export function ConnDestination({ conn, node, inbound, online }: {
  conn: ConnInfo; node: number; inbound?: Inbound; online?: boolean
}) {
  const [open, setOpen] = useState(false)
  if (conn.destination) return <EllipsisCell text={conn.destination} className="tabular-mono" />
  if (!conn.user_id || conn.is_forward || (inbound ? inbound.protocol !== 'snell' : !conn.id.startsWith('snell-'))) return <>—</>
  return <>
    <Button variant="outline" size="xs" className="self-start" aria-haspopup="dialog" onClick={() => setOpen(true)}>最近目标</Button>
    {open && <Dialog open onOpenChange={setOpen} title="最近目标"
      description="Snell 加密，无法对应到单条连接；以下为该用户最近访问的目标"
      footer={<Link to="/users/$userId" params={{ userId: String(conn.user_id) }} search={{ tab: 'access' }}
        className="text-primary-ink hover:underline" onClick={() => setOpen(false)}>查看用户访问记录 →</Link>}>
      {online === false ? '服务器离线，暂时无法查询' : inbound?.access_log === false ? '该入站未开启访问日志' :
        <Targets user={conn.user_id} node={node} tag={conn.inbound_tag} />}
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
