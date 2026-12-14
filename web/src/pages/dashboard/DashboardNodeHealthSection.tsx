import { Link, useNavigate } from '@tanstack/react-router'
import type { AuditLogItem } from '@/api/audit'
import type { NodeItem } from '@/api/nodes'
import { formatAuditActionLabel } from '@/lib/audit'
import { calcPct, fmtPct, fmtRate, fmtTime } from '@/lib/format'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TwoLineCell } from '@/components/ui/table'
import { Sparkline } from '@/components/charts/Sparkline'

export function DashboardNodeHealthSection({
  nodes,
  nodeSparklineMap,
  audits,
}: {
  nodes: NodeItem[]
  nodeSparklineMap: Map<number, number[]>
  audits: AuditLogItem[]
}) {
  const navigate = useNavigate()

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.7fr_1fr]">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>节点健康状况</CardTitle>
            <CardDescription>实时 CPU、内存与吞吐速率</CardDescription>
          </div>
          <Link to="/nodes" className="text-[12px] text-primary-ink hover:underline">
            全部节点 →
          </Link>
        </CardHeader>

        <div className="hidden md:block">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[22%]">节点</TableHead>
                <TableHead className="w-[15%] whitespace-nowrap">状态</TableHead>
                <TableHead className="w-[19%] whitespace-nowrap">CPU</TableHead>
                <TableHead className="w-[10%] whitespace-nowrap text-right">内存</TableHead>
                <TableHead className="w-[25%]">↑ / ↓ 速率</TableHead>
                <TableHead className="w-[9%] whitespace-nowrap text-right">连接</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {nodes.map((n) => {
                const st = n.status
                const memPct = st ? calcPct(st.mem_used, st.mem_total) : null
                const revOk = n.applied_rev === n.revision
                return (
                  <TableRow
                    key={n.id}
                    className="cursor-pointer"
                    onClick={() => void navigate({ to: '/nodes/$nodeId', params: { nodeId: String(n.id) } })}
                  >
                    <TableCell>
                      <TwoLineCell
                        primary={n.name}
                        primaryClassName="font-semibold text-foreground"
                        secondary={n.address}
                        secondaryClassName="tabular-mono"
                      />
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1">
                        {n.online ? (
                          <Badge variant="success">
                            <StatusDot variant="success" />
                            在线
                          </Badge>
                        ) : (
                          <Badge variant="destructive">
                            <StatusDot variant="destructive" />
                            离线
                          </Badge>
                        )}
                        {n.online && !revOk ? (
                          <Badge variant="warning" className="px-1.5 py-0 text-[10.5px]">
                            同步中
                          </Badge>
                        ) : null}
                      </div>
                    </TableCell>
                    <TableCell className="tabular-mono">
                      {n.online && st ? (
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span className="shrink-0 text-[12px]">{fmtPct(st.cpu_pct)}</span>
                          <Progress value={st.cpu_pct} warn={st.cpu_pct > 60} className="min-w-0 flex-1 max-w-[52px]" />
                        </div>
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                      {n.online && memPct !== null ? fmtPct(memPct) : '—'}
                    </TableCell>
                    <TableCell className="tabular-mono">
                      {n.online && st ? (
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="hidden shrink-0 xl:inline-flex">
                            <Sparkline
                              values={nodeSparklineMap.get(n.id) ?? []}
                              online={n.online}
                              width={40}
                              height={18}
                              ariaLabel={`${n.name} 近 15 分钟速率趋势`}
                            />
                          </span>
                          <TwoLineCell
                            className="min-w-0 flex-1"
                            primary={`↑ ${fmtRate(st.net_rx_bps)}`}
                            primaryClassName="tabular-mono text-[11.5px] text-chart-up"
                            secondary={`↓ ${fmtRate(st.net_tx_bps)}`}
                            secondaryClassName="tabular-mono text-[11.5px] text-chart-down"
                          />
                        </div>
                      ) : (
                        '—'
                      )}
                    </TableCell>
                    <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                      {n.online && st ? st.proxy_conns : '—'}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>

        <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
          {nodes.map((n) => (
            <div
              key={n.id}
              onClick={() => void navigate({ to: '/nodes/$nodeId', params: { nodeId: String(n.id) } })}
              className="flex cursor-pointer flex-col gap-2 rounded-[10px] border border-border bg-card p-3"
            >
              <div className="flex items-center justify-between gap-2">
                <strong className="min-w-0 flex-1 truncate text-[13px]">{n.name}</strong>
                {n.online ? (
                  <Badge variant="success" className="shrink-0">
                    在线
                  </Badge>
                ) : (
                  <Badge variant="destructive" className="shrink-0">
                    离线
                  </Badge>
                )}
              </div>
              <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                <span>
                  CPU {n.online && n.status ? fmtPct(n.status.cpu_pct) : '—'} · 连接{' '}
                  {n.online && n.status ? n.status.proxy_conns : 0}
                </span>
                {n.online && n.applied_rev !== n.revision ? (
                  <Badge variant="warning" className="px-1.5 py-0 text-[10.5px]">
                    同步中
                  </Badge>
                ) : null}
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>最近操作审计</CardTitle>
          <Link to="/logs" className="text-[12px] text-primary-ink hover:underline">
            查看全部 →
          </Link>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {audits.length === 0 ? (
            <p className="m-0 py-4 text-center text-[13px] text-muted-foreground">暂无审计记录</p>
          ) : (
            audits.map((a) => (
              <div
                key={a.id}
                className="flex gap-2.5 border-b border-border pb-2.5 last:border-0 last:pb-0"
              >
                <span className="tabular-mono shrink-0 text-[11px] text-muted-foreground">
                  {fmtTime(a.created_at, 'hm')}
                </span>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5 text-[13px]">
                    <Badge
                      className="max-w-[180px] overflow-hidden text-[11px]"
                      title={
                        formatAuditActionLabel(a.action) !== a.action
                          ? `${formatAuditActionLabel(a.action)} (${a.action})`
                          : a.action
                      }
                    >
                      <span className="truncate">{formatAuditActionLabel(a.action)}</span>
                    </Badge>
                    <strong className="truncate text-foreground">{a.target || a.actor}</strong>
                  </div>
                  <div className="mt-0.5 text-[12px] text-muted-foreground">
                    {a.actor} · {a.ip || '—'}
                  </div>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  )
}
