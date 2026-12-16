import { useMemo } from 'react'
import { Link } from '@tanstack/react-router'
import { Info } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { Forward, Inbound } from '@/api/types'
import { useForwards } from '@/api/forwards'
import { EMPTY_CONN_DEST_HINT, useNodeConns } from '@/api/conns'
import { useUsers } from '@/api/users'
import { fmtBytes, fmtDuration } from '@/lib/format'
import { formatConnUserDisplay, FORWARD_CONN_TOOLTIP } from '@/lib/inboundOrder'
import {
  formatInboundListen,
  getInboundDisplayName,
  getInboundLayerTags,
  isCertExpiringSoon,
  summarizeInboundSettings,
} from '@/lib/protocols'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { EllipsisCell, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tooltip } from '@/components/ui/tooltip'
import { NodeForwardsCards } from './NodeForwardsCards'

export function NodeInboundsTab({
  node,
  inbounds,
  onCreateForward,
  onKillConn,
}: {
  node: NodeItem
  inbounds: Inbound[]
  onCreateForward: () => void
  onKillConn: (connId: string) => void
}) {
  const nodeForwardsQ = useForwards({ node_id: node.id })
  const allForwardsQ = useForwards({})
  const connsQ = useNodeConns(node.id, undefined, { enabled: node.online })
  const usersQ = useUsers()

  const userNameMap = useMemo(() => {
    const map = new Map<number, string>()
    for (const u of usersQ.data?.users ?? []) map.set(u.id, u.name)
    return map
  }, [usersQ.data?.users])

  const nodeFwds = useMemo(() => nodeForwardsQ.data?.forwards ?? [], [nodeForwardsQ.data?.forwards])
  const allForwardsMap = useMemo(() => {
    const m = new Map<number, Forward>()
    for (const f of allForwardsQ.data?.forwards ?? []) m.set(f.id, f)
    return m
  }, [allForwardsQ.data?.forwards])
  const hostedRelays = useMemo(() => {
    const raw = node.relays_hosted ?? nodeFwds
    if (allForwardsMap.size === 0) return raw
    return raw.map((f) => allForwardsMap.get(f.id) ?? f)
  }, [node.relays_hosted, nodeFwds, allForwardsMap])
  const inboundRelays = useMemo(
    () =>
      node.relays_inbound ??
      (allForwardsQ.data?.forwards ?? []).filter((f) => f.relay_inbound?.node_id === node.id),
    [node.relays_inbound, allForwardsQ.data?.forwards, node.id],
  )
  const genericFwds: typeof nodeFwds = []
  const forwardMap = useMemo(() => {
    const m = new Map<number, Forward>(allForwardsMap)
    for (const f of nodeFwds) if (!m.has(f.id)) m.set(f.id, f)
    for (const f of hostedRelays) if (!m.has(f.id)) m.set(f.id, f)
    return m
  }, [allForwardsMap, nodeFwds, hostedRelays])
  const connInboundLabelMap = useMemo(() => {
    const m = new Map<string, string>()
    for (const ib of inbounds) {
      const label = getInboundDisplayName(ib)
      m.set(ib.tag, ib.port > 0 ? `${label} :${ib.port}` : label)
    }
    for (const f of nodeFwds) {
      const tag = `fwd-${f.id}`
      if (!m.has(tag)) m.set(tag, f.name || tag)
    }
    return m
  }, [inbounds, nodeFwds])
  const conns = connsQ.data?.conns ?? []
  const nowSec = Math.floor(Date.now() / 1000)

  return (
    <div className="flex flex-col gap-4">
      {/* 1. 本节点入站（完整表格；空时折叠成一行灰字） */}
      <Card>
        <CardHeader>
          <CardTitle>本服务器入站（{inbounds.length}）</CardTitle>
          <Link to="/inbounds" className="text-[12px] text-primary-ink hover:underline">
            入站管理 →
          </Link>
        </CardHeader>
        {inbounds.length === 0 ? (
          <CardContent className="py-3.5 text-[13px] text-muted-foreground">
            该服务器暂无入站配置
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>入站名称</TableHead>
                    <TableHead>协议</TableHead>
                    <TableHead>端口 / 监听</TableHead>
                    <TableHead>关键参数</TableHead>
                    <TableHead>访问日志</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {inbounds.map((ib) => {
                    const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings, ib.public_port)
                    const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
                    const effectiveNotAfter = ib.cert_ref?.not_after ?? ib.cert_info?.not_after
                    const certWarn = Boolean(effectiveNotAfter && isCertExpiringSoon(effectiveNotAfter))
                    return (
                      <TableRow key={ib.id}>
                        <TableCell>
                          <Link
                            to="/inbounds/$inboundId"
                            params={{ inboundId: String(ib.id) }}
                            className="block truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                            title={getInboundDisplayName(ib)}
                          >
                            {getInboundDisplayName(ib)}
                          </Link>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <ProtocolBadge protocol={ib.protocol} />
                            {ib.protocol.startsWith('snell') && (
                              <Tooltip content="Snell 限速由 nftables 实现，存在轻微误差；网速峰值为上报周期粒度">
                                <Info className="size-3.5 text-muted-foreground" />
                              </Tooltip>
                            )}
                            {layerTags.map((t) => (
                              <Badge key={t} className="text-[11px]">
                                {t}
                              </Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="tabular-mono font-semibold">{listen.primary}</div>
                          <div className="text-[11px] text-muted-foreground">{listen.sub}</div>
                        </TableCell>
                        <TableCell
                          className={
                            certWarn
                              ? 'whitespace-nowrap font-medium text-warning'
                              : 'whitespace-nowrap text-muted-foreground'
                          }
                        >
                          {summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info, ib.cert_ref)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          {ib.access_log ? (
                            <Badge variant="info">开启</Badge>
                          ) : (
                            <span className="text-muted-foreground">关闭</span>
                          )}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
            <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
              {inbounds.map((ib) => {
                const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings, ib.public_port)
                const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
                return (
                  <Link
                    key={ib.id}
                    to="/inbounds/$inboundId"
                    params={{ inboundId: String(ib.id) }}
                    className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3 no-underline"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <strong className="block truncate text-[13px] text-foreground">
                          {getInboundDisplayName(ib)}
                        </strong>
                      </div>
                      <div className="flex items-center gap-1">
                        <ProtocolBadge protocol={ib.protocol} />
                        {layerTags.map((t) => (
                          <Badge key={t} className="text-[10px]">
                            {t}
                          </Badge>
                        ))}
                      </div>
                    </div>
                    <div className="flex items-center justify-between text-[12px] text-muted-foreground">
                      <span>{summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info, ib.cert_ref)}</span>
                      <span className="tabular-mono">{listen.primary}</span>
                    </div>
                  </Link>
                )
              })}
            </div>
          </>
        )}
      </Card>

      <NodeForwardsCards
        genericFwds={genericFwds}
        hostedRelays={hostedRelays}
        inboundRelays={inboundRelays}
        forwardMap={forwardMap}
        onCreateForward={onCreateForward}
      />

      {/* 5. 当前实时连接 */}
      <Card>
        <CardHeader>
          <CardTitle>当前实时连接（{conns.length}）</CardTitle>
          <Link to="/connections" className="text-[12px] text-primary-ink hover:underline">
            全部连接 →
          </Link>
        </CardHeader>
        {!node.online ? (
          <CardContent className="py-3.5 text-[13px] text-muted-foreground">
            服务器离线，无法拉取实时连接
          </CardContent>
        ) : conns.length === 0 ? (
          <CardContent className="py-3.5 text-[13px] text-muted-foreground">
            暂无活跃连接
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>用户</TableHead>
                    <TableHead>入站</TableHead>
                    <TableHead>目标地址</TableHead>
                    <TableHead className="text-right">已传输流量</TableHead>
                    <TableHead className="text-right">时长</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {conns.map((c) => (
                    <TableRow key={c.id}>
                      <TableCell className="whitespace-nowrap font-semibold">
                        {formatConnUserDisplay(c, userNameMap)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {c.is_forward ? (
                          <div className="inline-flex items-center gap-1.5">
                            {c.forward_id && !c.forward_deleted ? (
                              <Link
                                to="/forwards/$forwardId"
                                params={{ forwardId: String(c.forward_id) }}
                                className="font-medium text-primary-ink hover:underline"
                              >
                                {c.forward_name || `转发 #${c.forward_id}`}
                              </Link>
                            ) : (
                              <span className="text-muted-foreground">已删除的转发</span>
                            )}
                            <Tooltip content={FORWARD_CONN_TOOLTIP} side="top">
                              <Badge variant="info" className="cursor-help text-[10.5px]">
                                转发
                              </Badge>
                            </Tooltip>
                          </div>
                        ) : (
                          connInboundLabelMap.get(c.inbound_tag) ?? c.inbound_tag
                        )}
                      </TableCell>
                      <TableCell>
                        {c.destination ? (
                          <EllipsisCell text={c.destination} className="tabular-mono" />
                        ) : (
                          <span
                            className="cursor-help text-muted-foreground"
                            title={EMPTY_CONN_DEST_HINT}
                          >
                            —
                          </span>
                        )}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right">
                        ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right">
                        {fmtDuration(Math.max(0, nowSec - c.start))}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-right">
                        <Button
                          variant="destructive-outline"
                          size="xs"
                          onClick={() => onKillConn(c.id)}
                        >
                          断开
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
              {conns.map((c) => (
                <div key={c.id} className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3">
                  <div className="flex items-center justify-between gap-2">
                    <strong className="text-[13px]">{formatConnUserDisplay(c, userNameMap)}</strong>
                    {c.is_forward ? (
                      <span className="inline-flex items-center gap-1 text-[12px]">
                        {c.forward_id && !c.forward_deleted ? (
                          <Link
                            to="/forwards/$forwardId"
                            params={{ forwardId: String(c.forward_id) }}
                            className="truncate font-medium text-primary-ink hover:underline"
                          >
                            {c.forward_name || `转发 #${c.forward_id}`}
                          </Link>
                        ) : (
                          <span className="text-muted-foreground">已删除的转发</span>
                        )}
                        <Tooltip content={FORWARD_CONN_TOOLTIP} side="top">
                          <Badge variant="info" className="cursor-help text-[10px]">
                            转发
                          </Badge>
                        </Tooltip>
                      </span>
                    ) : (
                      <span className="truncate text-[12px] text-muted-foreground">
                        {connInboundLabelMap.get(c.inbound_tag) ?? c.inbound_tag}
                      </span>
                    )}
                  </div>
                  {c.destination ? (
                    <div className="tabular-mono truncate text-[12px]" title={c.destination}>
                      {c.destination}
                    </div>
                  ) : (
                    <div
                      className="cursor-help text-[12px] text-muted-foreground"
                      title={EMPTY_CONN_DEST_HINT}
                    >
                      —
                    </div>
                  )}
                  <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                    <span>
                      ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                    </span>
                    <Button variant="destructive-outline" size="xs" onClick={() => onKillConn(c.id)}>
                      断开
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </Card>
    </div>
  )
}
