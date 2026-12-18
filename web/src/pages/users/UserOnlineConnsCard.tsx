import { ConnSource, ConnDestination, ConnTable, ConnTraffic, ConnPath } from '@/components/ConnDisplay'
import { forwardHint } from '@/lib/connDisplay'
import { useNodes } from '@/api/nodes'
import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { AlertTriangle, RefreshCw, Server, Unplug } from 'lucide-react'
import { EMPTY_CONN_DEST_HINT, useAllConns } from '@/api/conns'
import { useForwards } from '@/api/forwards'
import { useAllInbounds } from '@/api/inbounds'
import type { AggregatedConn, UserDetail } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import { getInboundDisplayName } from '@/lib/protocols'
import { Badge } from '@/components/ui/badge'
import { Tooltip } from '@/components/ui/tooltip'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { EllipsisCell, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { IpWithGeo } from '@/components/IpWithGeo'

export function UserOnlineNodesCard({
  user,
  nodeNameMap,
}: {
  user: UserDetail
  nodeNameMap: Map<number, string>
}) {
  if (user.online_nodes.length === 0) return null
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>在线服务器分布（{user.online_nodes.length}）</CardTitle>
          <CardDescription>来自各在线服务器的实时活跃会话上报</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="flex flex-wrap gap-2.5">
        {user.online_nodes.map((on) => {
          const name = nodeNameMap.get(on.node_id) ?? `服务器 #${on.node_id}`
          return (
            <Link
              key={on.node_id}
              to="/nodes/$nodeId"
              params={{ nodeId: String(on.node_id) }}
              className="flex flex-wrap items-center gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2 text-[12px] transition-colors hover:bg-accent"
            >
              <Server className="size-3.5 text-primary" />
              <span className="font-semibold text-foreground">{name}</span>
              <Badge variant="teal" className="tabular-mono">
                {on.conns} 连接
              </Badge>
              {on.ips.length > 0 && (
                <span className="inline-flex flex-wrap items-center gap-1.5 text-muted-foreground">
                  {on.ips.map((ip) => (
                    <IpWithGeo key={ip} ip={ip} />
                  ))}
                </span>
              )}
            </Link>
          )
        })}
      </CardContent>
    </Card>
  )
}

export function UserOnlineConnsCard({
  userId,
  nodeNameMap,
  onKillConn,
}: {
  userId: number
  nodeNameMap: Map<number, string>
  onKillConn: (conn: AggregatedConn) => void
}) {
  const nodesQ = useNodes()
  const connsQ = useAllConns({ user_id: userId }, { enabled: true })
  const inboundsQ = useAllInbounds()
  const onlineByNode = useMemo(() => new Map(nodesQ.data?.map(n => [n.id, n.online])), [nodesQ.data])
  const inboundByTag = useMemo(
    () => new Map(inboundsQ.data?.inbounds.map(ib => [`${ib.node_id}:${ib.tag}`, ib])),
    [inboundsQ.data],
  )
  const forwardsQ = useForwards()
  const inboundLabelMap = useMemo(() => {
    const m = new Map<string, string>()
    for (const ib of inboundsQ.data?.inbounds ?? []) {
      const label = getInboundDisplayName(ib)
      m.set(`${ib.node_id}:${ib.tag}`, ib.port > 0 ? `${label} :${ib.port}` : label)
    }
    for (const f of forwardsQ.data?.forwards ?? []) {
      const key = `${f.node_id}:fwd-${f.id}`
      if (!m.has(key)) m.set(key, f.name || `fwd-${f.id}`)
    }
    return m
  }, [inboundsQ.data?.inbounds, forwardsQ.data?.forwards])
  const conns = useMemo(() => connsQ.data?.conns ?? [], [connsQ.data?.conns])
  const partialNodes = connsQ.data?.partial_nodes ?? []
  const nowSec = Math.floor(Date.now() / 1000)
  const [page, setPage] = useState(1)
  const PAGE_SIZE = 50
  const totalPages = Math.max(1, Math.ceil(conns.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pagedConns = useMemo(
    () => conns.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE),
    [conns, safePage],
  )

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>当前在线连接（{conns.length}）</CardTitle>
          <CardDescription>汇总所有在线服务器上属于该用户的实时代理会话，每 5 秒自动刷新</CardDescription>
        </div>
        <Button
          variant="outline"
          size="xs"
          onClick={() => void connsQ.refetch()}
          disabled={connsQ.isFetching}
        >
          <RefreshCw className={connsQ.isFetching ? 'animate-spin' : ''} />
          刷新
        </Button>
      </CardHeader>

      {partialNodes.length > 0 && (
        <div className="flex items-center gap-2 border-b border-warning-border bg-warning-soft px-4 py-2.5 text-[12px] text-warning md:px-5">
          <AlertTriangle className="size-4 shrink-0" />
          <span>
            部分服务器未响应（
            {partialNodes.map((nid) => nodeNameMap.get(nid) ?? `#${nid}`).join('、')}
            ），连接列表可能不完整
          </span>
        </div>
      )}

      {connsQ.isLoading ? (
        <CardContent className="flex flex-col gap-2.5">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </CardContent>
      ) : connsQ.isError ? (
        <CardContent>
          <ErrorState
            title="加载在线连接失败"
            message={connsQ.error instanceof Error ? connsQ.error.message : '请稍后重试'}
            onRetry={() => void connsQ.refetch()}
          />
        </CardContent>
      ) : conns.length === 0 ? (
        <CardContent className="py-8 text-center text-[13px] text-muted-foreground">
          当前无活跃连接
        </CardContent>
      ) : (
        <>
            <ConnTable>
              <TableHeader>
                <TableRow>
                  <TableHead>服务器 / 入站</TableHead>
                  <TableHead className="w-[68px]">传输</TableHead>
                  <TableHead>来源地址</TableHead>
                  <TableHead title={EMPTY_CONN_DEST_HINT}>目标地址</TableHead>
                  <TableHead className="w-[112px] text-right">已传输流量</TableHead>
                  <TableHead className="hidden w-[90px] text-right @[900px]:table-cell">持续时长</TableHead>
                  <TableHead className="w-[96px] text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pagedConns.map((c) => {
                  return (
                    <TableRow key={`${c.node_id}-${c.id}`}>
                      <TableCell className="whitespace-nowrap">
                        <div title={nodeNameMap.get(c.node_id)} className="truncate font-medium text-foreground">
                          {nodeNameMap.get(c.node_id) ?? `服务器 #${c.node_id}`}
                        </div>
                        <div className="flex items-center gap-1 text-[11px] text-muted-foreground">
                          {c.is_forward ? (
                            <>
                              {c.forward_id && !c.forward_deleted ? (
                                <Link
                                  title={c.forward_name}
                                  to="/forwards/$forwardId"
                                  params={{ forwardId: String(c.forward_id) }}
                                  className="truncate text-primary-ink hover:underline"
                                >
                                  {c.forward_name || `转发 #${c.forward_id}`}
                                </Link>
                              ) : (
                                <span>已删除的转发</span>
                              )}
                              <Tooltip content={forwardHint(c)} side="top">
                                <Badge variant="info" className="cursor-help text-[10px]">
                                  转发
                                </Badge>
                              </Tooltip>
                            </>
                          ) : (
                            <EllipsisCell text={inboundLabelMap.get(`${c.node_id}:${c.inbound_tag}`) ?? c.inbound_tag} />
                          )}
                        </div>
                        <ConnPath conn={c} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <Badge variant="default" className="tabular-mono">
                          {c.network.toUpperCase()}
                        </Badge>
                      </TableCell>
                      <TableCell className="tabular-mono truncate text-[12px] text-muted-foreground">
                        <ConnSource conn={c}><EllipsisCell text={c.source} /></ConnSource>
                      </TableCell>
                      <TableCell>
                        <ConnDestination
                          groups={connsQ.data?.target_groups}
                          conn={c}
                          node={c.node_id}
                          online={onlineByNode.get(c.node_id)}
                          inbound={inboundByTag.get(`${c.node_id}:${c.inbound_tag}`)}
                        />
                      </TableCell>
                      <ConnTraffic conn={c} now={nowSec} />
                      <TableCell className="whitespace-nowrap text-right">
                        <Button
                          variant="destructive-outline"
                          size="xs"
                          onClick={() => onKillConn(c)}
                        >
                          <Unplug />
                          断开
                        </Button>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </ConnTable>

          <div className="flex flex-col gap-2.5 p-3 md:hidden">
            {pagedConns.map((c) => (
              <div
                key={`${c.node_id}-${c.id}`}
                className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/30 p-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex min-w-0 items-center gap-1 truncate text-[12px] font-semibold text-foreground">
                    <span className="truncate">{nodeNameMap.get(c.node_id) ?? `#${c.node_id}`} /</span>
                    {c.is_forward ? (
                      <>
                        {c.forward_id && !c.forward_deleted ? (
                          <Link
                            title={c.forward_name}
                            to="/forwards/$forwardId"
                            params={{ forwardId: String(c.forward_id) }}
                            className="truncate text-primary-ink hover:underline"
                          >
                            {c.forward_name || `转发 #${c.forward_id}`}
                          </Link>
                        ) : (
                          <span className="text-muted-foreground">已删除的转发</span>
                        )}
                        <Tooltip content={forwardHint(c)}>
                          <Badge variant="info" className="shrink-0 text-[10px]">转发</Badge>
                        </Tooltip>
                      </>
                    ) : (
                      <span className="truncate">
                        {inboundLabelMap.get(`${c.node_id}:${c.inbound_tag}`) ?? c.inbound_tag}
                      </span>
                    )}
                  </span>
                  <Badge variant="default">{c.network.toUpperCase()}</Badge>
                </div>
                <ConnPath conn={c} />
                <ConnSource conn={c} />
                <ConnDestination
                  groups={connsQ.data?.target_groups}
                  conn={c}
                  node={c.node_id}
                  online={onlineByNode.get(c.node_id)}
                  inbound={inboundByTag.get(`${c.node_id}:${c.inbound_tag}`)}
                />
                <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                  <span>
                    ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                  </span>
                  <Button variant="destructive-outline" size="xs" onClick={() => onKillConn(c)}>
                    断开
                  </Button>
                </div>
              </div>
            ))}
          </div>

          {totalPages > 1 && (
            <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-[12px] text-muted-foreground">
              <span>
                第 {safePage} / {totalPages} 页 · 共 {conns.length} 条
              </span>
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="xs"
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  上一页
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  下一页
                </Button>
              </div>
            </div>
          )}
        </>
      )}
    </Card>
  )
}
