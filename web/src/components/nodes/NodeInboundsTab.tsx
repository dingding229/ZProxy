import { useMemo } from 'react'
import { Link } from '@tanstack/react-router'
import { Info, Plus } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { Inbound } from '@/api/types'
import { useForwards } from '@/api/forwards'
import { EMPTY_CONN_DEST_HINT, useNodeConns } from '@/api/conns'
import { useUsers } from '@/api/users'
import { fmtBytes, fmtDuration } from '@/lib/format'
import {
  formatInboundListen,
  getInboundDisplayName,
  getInboundLayerTags,
  isCertExpiringSoon,
  summarizeInboundSettings,
} from '@/lib/protocols'
import { formatForwardListen, isDevRelaysEnabled } from '@/lib/relays'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { EllipsisCell, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tooltip } from '@/components/ui/tooltip'
import {
  ForwardListenCell,
  ForwardStatusBadge,
  ForwardTargetsCell,
  RelayTargetLink,
} from '@/components/forwards/ForwardShared'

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
  const relaysEnabled = isDevRelaysEnabled()
  const nodeForwardsQ = useForwards({ node_id: node.id })
  const allForwardsQ = useForwards({}, { enabled: relaysEnabled })
  const connsQ = useNodeConns(node.id, undefined, { enabled: node.online })
  const usersQ = useUsers()

  const userNameMap = useMemo(() => {
    const map = new Map<number, string>()
    for (const u of usersQ.data?.users ?? []) map.set(u.id, u.name)
    return map
  }, [usersQ.data?.users])

  const nodeFwds = useMemo(() => nodeForwardsQ.data?.forwards ?? [], [nodeForwardsQ.data?.forwards])
  const hostedRelays = useMemo(
    () => node.relays_hosted ?? nodeFwds.filter((f) => f.kind === 'relay'),
    [node.relays_hosted, nodeFwds],
  )
  const inboundRelays = useMemo(
    () =>
      node.relays_inbound ??
      (allForwardsQ.data?.forwards ?? []).filter(
        (f) => f.kind === 'relay' && f.relay_inbound?.node_id === node.id,
      ),
    [node.relays_inbound, allForwardsQ.data?.forwards, node.id],
  )
  const genericFwds = useMemo(
    () => (relaysEnabled ? nodeFwds.filter((f) => f.kind !== 'relay') : nodeFwds),
    [relaysEnabled, nodeFwds],
  )
  const conns = connsQ.data?.conns ?? []
  const nowSec = Math.floor(Date.now() / 1000)

  return (
    <div className="flex flex-col gap-4">
      {/* 1. 本节点入站（完整表格；空时折叠成一行灰字） */}
      <Card>
        <CardHeader>
          <CardTitle>本节点入站（{inbounds.length}）</CardTitle>
          <Link to="/inbounds" className="text-[12px] text-primary-ink hover:underline">
            入站管理 →
          </Link>
        </CardHeader>
        {inbounds.length === 0 ? (
          <CardContent className="py-3.5 text-[13px] text-muted-foreground">
            该节点暂无入站配置
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>入站标识</TableHead>
                    <TableHead>协议</TableHead>
                    <TableHead>端口 / 监听</TableHead>
                    <TableHead>关键参数</TableHead>
                    <TableHead>用户范围</TableHead>
                    <TableHead>访问日志</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {inbounds.map((ib) => {
                    const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
                    const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
                    const certWarn = Boolean(
                      ib.cert_info && isCertExpiringSoon(ib.cert_info.not_after),
                    )
                    return (
                      <TableRow key={ib.id}>
                        <TableCell>
                          <Link
                            to="/inbounds/$inboundId"
                            params={{ inboundId: String(ib.id) }}
                            className="block truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                            title={`${getInboundDisplayName(ib)}（${ib.tag}）`}
                          >
                            {getInboundDisplayName(ib)}
                          </Link>
                          {ib.name && ib.name.trim() !== ib.tag && (
                            <div className="tabular-mono truncate text-[11px] text-muted-foreground">
                              {ib.tag}
                            </div>
                          )}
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
                          {summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          {ib.all_users ? '全部用户' : `${ib.user_ids.length} 名指定用户`}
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
                const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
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
                        {ib.name && ib.name.trim() !== ib.tag && (
                          <span className="tabular-mono text-[11px] text-muted-foreground">
                            {ib.tag}
                          </span>
                        )}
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
                      <span>{summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info)}</span>
                      <span className="tabular-mono">{listen.primary}</span>
                    </div>
                  </Link>
                )
              })}
            </div>
          </>
        )}
      </Card>

      {/* 2. 通用转发 */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <CardTitle>
              {relaysEnabled
                ? `通用转发（${genericFwds.length}）`
                : `端口转发（${genericFwds.length}）`}
            </CardTitle>
            <Link to="/forwards" className="text-[12px] text-primary-ink hover:underline">
              全部转发 →
            </Link>
          </div>
          <Button variant="outline" size="xs" onClick={onCreateForward}>
            <Plus />
            添加转发
          </Button>
        </CardHeader>
        {genericFwds.length === 0 ? (
          <CardContent className="py-3.5 text-[13px] text-muted-foreground">
            暂无端口转发规则
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>名称</TableHead>
                    <TableHead>监听</TableHead>
                    <TableHead>目标 / 均衡</TableHead>
                    <TableHead className="text-right">今日流量</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {genericFwds.map((f) => (
                    <TableRow key={f.id}>
                      <TableCell className="whitespace-nowrap">
                        <Link
                          to="/forwards/$forwardId"
                          params={{ forwardId: String(f.id) }}
                          className="font-semibold text-foreground hover:text-primary-ink hover:underline"
                        >
                          {f.name}
                        </Link>
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <ForwardListenCell listen={f.listen} port={f.port} network={f.network} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <ForwardTargetsCell forward={f} />
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                        ↑ {fmtBytes(f.today_up)} · ↓ {fmtBytes(f.today_down)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <ForwardStatusBadge forward={f} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-right">
                        <Link to="/forwards/$forwardId" params={{ forwardId: String(f.id) }}>
                          <Button variant="outline" size="xs">
                            详情
                          </Button>
                        </Link>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <div className="flex flex-col gap-2 p-3 md:hidden">
              {genericFwds.map((f) => (
                <Link
                  key={f.id}
                  to="/forwards/$forwardId"
                  params={{ forwardId: String(f.id) }}
                  className="flex flex-col gap-1 rounded-[8px] border border-border p-3 no-underline"
                >
                  <div className="flex items-center justify-between gap-2">
                    <strong className="text-[13px] text-foreground">{f.name}</strong>
                    <ForwardStatusBadge forward={f} />
                  </div>
                  <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                    <span>
                      {formatForwardListen(f.listen, f.port)} · {f.network.toUpperCase()}
                    </span>
                    <span>
                      {f.targets[0]?.addr || '—'}
                      {f.targets.length > 1 ? ` +${f.targets.length - 1}` : ''}
                    </span>
                  </div>
                </Link>
              ))}
            </div>
          </>
        )}
      </Card>

      {/* 3 & 4. 中转入口（本节点承载 & 指向本节点入站） */}
      {relaysEnabled && (
        <>
          <Card>
            <CardHeader>
              <CardTitle>本节点承载的转发（{hostedRelays.length}）</CardTitle>
              <Link to="/forwards" className="text-[12px] text-primary-ink hover:underline">
                全部转发 →
              </Link>
            </CardHeader>
            {hostedRelays.length === 0 ? (
              <CardContent className="py-3.5 text-[13px] text-muted-foreground">
                本节点暂未承载转发
              </CardContent>
            ) : (
              <>
                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>名称</TableHead>
                        <TableHead className="w-[150px]">监听</TableHead>
                        <TableHead>指向落地入站</TableHead>
                        <TableHead className="w-[160px] text-right">今日流量</TableHead>
                        <TableHead className="w-[96px]">状态</TableHead>
                        <TableHead className="w-[72px] text-right">操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {hostedRelays.map((f) => (
                        <TableRow key={f.id}>
                          <TableCell>
                            <Link
                              to="/forwards/$forwardId"
                              params={{ forwardId: String(f.id) }}
                              className="block truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                            >
                              {f.name}
                            </Link>
                          </TableCell>
                          <TableCell>
                            <ForwardListenCell
                              listen={f.listen}
                              port={f.port}
                              portEnd={f.port_end}
                              network={f.network}
                            />
                          </TableCell>
                          <TableCell>
                            <RelayTargetLink forward={f} />
                          </TableCell>
                          <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                            ↑ {fmtBytes(f.today_up)} · ↓ {fmtBytes(f.today_down)}
                          </TableCell>
                          <TableCell>
                            <ForwardStatusBadge forward={f} />
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-right">
                            <Link to="/forwards/$forwardId" params={{ forwardId: String(f.id) }}>
                              <Button variant="outline" size="xs">
                                详情
                              </Button>
                            </Link>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                <div className="flex flex-col gap-2 p-3 md:hidden">
                  {hostedRelays.map((f) => (
                    <Link
                      key={f.id}
                      to="/forwards/$forwardId"
                      params={{ forwardId: String(f.id) }}
                      className="flex flex-col gap-1 rounded-[8px] border border-border p-3 no-underline"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <strong className="truncate text-[13px] text-foreground">{f.name}</strong>
                        <ForwardStatusBadge forward={f} />
                      </div>
                      <div className="tabular-mono text-[12px] text-muted-foreground">
                        {formatForwardListen(f.listen, f.port, f.port_end)} · ↑ {fmtBytes(f.today_up)} · ↓ {fmtBytes(f.today_down)}
                      </div>
                    </Link>
                  ))}
                </div>
              </>
            )}
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>指向本节点入站的转发（{inboundRelays.length}）</CardTitle>
            </CardHeader>
            {inboundRelays.length === 0 ? (
              <CardContent className="py-3.5 text-[13px] text-muted-foreground">
                暂无指向本节点入站的转发
              </CardContent>
            ) : (
              <>
                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>转发节点</TableHead>
                        <TableHead className="w-[150px]">转发监听</TableHead>
                        <TableHead>目标入站</TableHead>
                        <TableHead className="w-[160px] text-right">今日流量</TableHead>
                        <TableHead className="w-[96px]">状态</TableHead>
                        <TableHead className="w-[72px] text-right">操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {inboundRelays.map((f) => (
                        <TableRow key={f.id}>
                          <TableCell>
                            <Link
                              to="/nodes/$nodeId"
                              params={{ nodeId: String(f.node_id) }}
                              className="block truncate font-semibold text-primary-ink hover:underline"
                            >
                              {f.node_name}
                            </Link>
                          </TableCell>
                          <TableCell>
                            <ForwardListenCell
                              listen={f.listen}
                              port={f.port}
                              portEnd={f.port_end}
                              network={f.network}
                            />
                          </TableCell>
                          <TableCell>
                            {f.relay_inbound ? (
                              <Link
                                to="/inbounds/$inboundId"
                                params={{ inboundId: String(f.relay_inbound.id) }}
                                className="tabular-mono block truncate font-semibold text-primary-ink hover:underline"
                              >
                                {f.relay_inbound.tag || f.relay_inbound.name || `#${f.relay_inbound.id}`}
                                {f.relay_inbound.port > 0 ? ` :${f.relay_inbound.port}` : ''}
                              </Link>
                            ) : (
                              '—'
                            )}
                          </TableCell>
                          <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                            ↑ {fmtBytes(f.today_up)} · ↓ {fmtBytes(f.today_down)}
                          </TableCell>
                          <TableCell>
                            <ForwardStatusBadge forward={f} />
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-right">
                            <Link to="/forwards/$forwardId" params={{ forwardId: String(f.id) }}>
                              <Button variant="outline" size="xs">
                                详情
                              </Button>
                            </Link>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                <div className="flex flex-col gap-2 p-3 md:hidden">
                  {inboundRelays.map((f) => (
                    <Link
                      key={f.id}
                      to="/forwards/$forwardId"
                      params={{ forwardId: String(f.id) }}
                      className="flex flex-col gap-1 rounded-[8px] border border-border p-3 no-underline"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <strong className="truncate text-[13px] text-foreground">{f.node_name}</strong>
                        <ForwardStatusBadge forward={f} />
                      </div>
                      <div className="tabular-mono text-[12px] text-muted-foreground">
                        {formatForwardListen(f.listen, f.port, f.port_end)} →{' '}
                        {f.relay_inbound
                          ? `${f.relay_inbound.tag || `#${f.relay_inbound.id}`}${f.relay_inbound.port > 0 ? ` :${f.relay_inbound.port}` : ''}`
                          : '—'}
                      </div>
                    </Link>
                  ))}
                </div>
              </>
            )}
          </Card>
        </>
      )}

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
            节点离线，无法拉取实时连接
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
                        {userNameMap.get(c.user_id) ?? `用户 #${c.user_id}`}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap">{c.inbound_tag}</TableCell>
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
                    <strong className="text-[13px]">{userNameMap.get(c.user_id) ?? `用户 #${c.user_id}`}</strong>
                    <span className="tabular-mono text-[12px] text-muted-foreground">{c.inbound_tag}</span>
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
