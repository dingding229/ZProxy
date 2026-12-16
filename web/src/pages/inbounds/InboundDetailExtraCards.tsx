import { Link } from '@tanstack/react-router'
import { Plus } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { Forward, Inbound } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import {
  FORWARD_HEALTH_ERROR_ZH,
  formatForwardFullPath,
  formatForwardListen,
  getForwardHopCount,
} from '@/lib/relays'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { MaskedSecret } from '@/components/ui/masked-secret'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ForwardListenCell, ForwardStatusBadge } from '@/components/forwards/ForwardShared'
import { InboundSocksAccountsSection } from '@/components/inbounds/InboundSocksAccountsSection'

export function InboundDetailExtraCards({
  ib,
  portRange,
  landingAddr,
  listenPrimary,
  relays,
  relaysLoading,
  nodeMap,
  onAddRelay,
  onEditRelay,
  onDeleteRelay,
}: {
  ib: Inbound
  portRange: boolean
  landingAddr: string
  listenPrimary: string
  relays: Forward[]
  relaysLoading: boolean
  nodeMap: Map<number, NodeItem>
  onAddRelay: () => void
  onEditRelay: (rf: Forward) => void
  onDeleteRelay: (rf: Forward) => void
}) {
  return (
    <>
      {ib.xhttp_split && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>上下行分离（XHTTP Split）</CardTitle>
              <CardDescription>
                上行通过 CDN 回源至本入站，下行直连同服务器 REALITY 入站
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 gap-3 text-[13px] sm:grid-cols-3">
              <div className="flex flex-col gap-0.5">
                <span className="text-[12px] text-muted-foreground">下行 REALITY 入站</span>
                <Link
                  to="/inbounds/$inboundId"
                  params={{ inboundId: String(ib.xhttp_split.download_inbound_id) }}
                  className="tabular-mono font-semibold text-primary-ink hover:underline"
                >
                  {ib.xhttp_split.download_inbound_tag || `#${ib.xhttp_split.download_inbound_id}`}
                </Link>
              </div>
              <div className="flex flex-col gap-0.5">
                <span className="text-[12px] text-muted-foreground">CDN 入口</span>
                <span className="tabular-mono font-medium">
                  {ib.xhttp_split.cdn_host}:{ib.xhttp_split.cdn_port}
                </span>
              </div>
              <div className="flex flex-col gap-0.5">
                <span className="text-[12px] text-muted-foreground">下行地址</span>
                <span className="tabular-mono font-medium">
                  {ib.xhttp_split.download_host || '（默认服务器公网地址）'}
                </span>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {ib.vless_encryption && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>VLESS Encryption</CardTitle>
              <CardDescription>
                客户端配置使用的加密串（由服务端 decryption 自动派生），默认打码保护
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <MaskedSecret label="vless_encryption（客户端）" value={ib.vless_encryption} />
          </CardContent>
        </Card>
      )}

      {ib.protocol === 'socks5' && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>用户账号</CardTitle>
              <CardDescription>
                列出当前有权使用该 Socks5 入站的用户账号，修改后会同步到该用户的所有 Socks5 入站
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <InboundSocksAccountsSection inboundId={ib.id} />
          </CardContent>
        </Card>
      )}

      {(portRange || (ib.user_ports && ib.user_ports.length > 0)) && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>已分配用户端口（{ib.user_ports?.length ?? 0}）</CardTitle>
              <CardDescription>
                每用户独占一个监听端口，系统在配置的端口范围内自动分配
              </CardDescription>
            </div>
          </CardHeader>
          <div className="overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>用户</TableHead>
                  <TableHead className="text-right">分配端口</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {!ib.user_ports || ib.user_ports.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={2} className="py-6 text-center text-muted-foreground">
                      暂无已分配的用户端口
                    </TableCell>
                  </TableRow>
                ) : (
                  ib.user_ports.map((up) => (
                    <TableRow key={`${up.user_id}-${up.port}`}>
                      <TableCell className="whitespace-nowrap font-medium">
                        <Link
                          to="/users/$userId"
                          params={{ userId: String(up.user_id) }}
                          className="text-primary-ink hover:underline"
                        >
                          {up.user_name || `用户 #${up.user_id}`}
                        </Link>
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right font-semibold">
                        :{up.port}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </Card>
      )}

      <Card>
        <CardHeader>
          <div>
            <CardTitle>转发（{relays.length}）</CardTitle>
              <CardDescription>
                {portRange
                  ? `转发按端口段 1:1 映射至落地端口（${landingAddr ? `${landingAddr}:${listenPrimary}` : listenPrimary}），流量不重复计入用户`
                  : `转发目标（${landingAddr ? `${landingAddr}:${ib.port}` : `:${ib.port}`}）跟随本入站自动同步，流量不重复计入用户`}
              </CardDescription>
            </div>
            <Button variant="default" size="sm" onClick={onAddRelay}>
              <Plus />
              添加转发
            </Button>
          </CardHeader>

          {relaysLoading ? (
            <CardContent className="flex flex-col gap-2">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </CardContent>
          ) : (
            <>
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>转发服务器 / 路径</TableHead>
                      <TableHead>监听</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead>落地可达性</TableHead>
                      <TableHead className="text-right">今日流量</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {relays.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                          暂无转发，点击右上角「添加转发」即可创建
                        </TableCell>
                      </TableRow>
                    ) : (
                      relays.map((rf) => {
                        const rNode = nodeMap.get(rf.node_id)
                        const h = rf.health[0]
                        const hopCount = getForwardHopCount(rf)
                        const fullPath = formatForwardFullPath(rf)
                        return (
                          <TableRow key={rf.id}>
                            <TableCell>
                              <div className="flex min-w-0 items-center gap-1.5">
                                <Link
                                  to="/nodes/$nodeId"
                                  params={{ nodeId: String(rf.node_id) }}
                                  className="truncate font-semibold text-primary-ink hover:underline"
                                >
                                  {rf.node_name || rNode?.name || `#${rf.node_id}`}
                                </Link>
                                {hopCount > 1 && (
                                  <Badge variant="info" className="shrink-0 px-1.5 py-0 text-[10px]">
                                    {hopCount} 跳
                                  </Badge>
                                )}
                              </div>
                              {hopCount > 1 ? (
                                <div
                                  className="tabular-mono truncate text-[11px] text-muted-foreground"
                                  title={`${fullPath} → 本入站`}
                                >
                                  {fullPath} → 本入站
                                </div>
                              ) : rNode?.address ? (
                                <div className="tabular-mono truncate text-[11px] text-muted-foreground">
                                  {rNode.address}
                                </div>
                              ) : null}
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <ForwardListenCell
                                listen={rf.listen}
                                port={rf.port}
                                portEnd={rf.port_end}
                                publicPort={rf.public_port}
                                network={rf.network}
                              />
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <ForwardStatusBadge forward={rf} />
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              {!ib.enabled || !rf.enabled ? (
                                <span className="text-muted-foreground">—</span>
                              ) : rf.status === 'offline' ? (
                                <Badge variant="warning">服务器离线</Badge>
                              ) : !rf.health_check ? (
                                <Badge>未开启</Badge>
                              ) : !h ? (
                                <Badge>等待探测</Badge>
                              ) : h.ok ? (
                                <Badge variant="success">
                                  <StatusDot variant="success" />
                                  {h.latency_ms} ms
                                </Badge>
                              ) : (
                                <Badge variant="destructive">
                                  <StatusDot variant="destructive" />
                                  {FORWARD_HEALTH_ERROR_ZH[h.error] ?? h.error}
                                </Badge>
                              )}
                            </TableCell>
                            <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                              ↑ {fmtBytes(rf.today_up)} · ↓ {fmtBytes(rf.today_down)}
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-right">
                              <div className="inline-flex items-center gap-1">
                                <Link
                                  to="/forwards/$forwardId"
                                  params={{ forwardId: String(rf.id) }}
                                >
                                  <Button variant="outline" size="sm">
                                    详情
                                  </Button>
                                </Link>
                                <Button
                                  variant="outline"
                                  size="sm"
                                  onClick={() => onEditRelay(rf)}
                                >
                                  编辑
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                                  onClick={() => onDeleteRelay(rf)}
                                >
                                  删除
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        )
                      })
                    )}
                  </TableBody>
                </Table>
              </div>

              <div className="flex flex-col gap-2 p-3 md:hidden">
                {relays.length === 0 ? (
                  <div className="py-4 text-center text-[13px] text-muted-foreground">
                    暂无转发
                  </div>
                ) : (
                  relays.map((rf) => {
                    const hopCount = getForwardHopCount(rf)
                    return (
                      <Link
                        key={rf.id}
                        to="/forwards/$forwardId"
                        params={{ forwardId: String(rf.id) }}
                        className="flex flex-col gap-1 rounded-[8px] border border-border bg-muted p-3 no-underline"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <strong className="truncate text-[13px] text-foreground">
                              {rf.node_name}
                            </strong>
                            {hopCount > 1 && (
                              <Badge variant="info" className="shrink-0 px-1.5 py-0 text-[10px]">
                                {hopCount} 跳
                              </Badge>
                            )}
                          </div>
                          <ForwardStatusBadge forward={rf} />
                        </div>
                        {hopCount > 1 && (
                          <div className="tabular-mono truncate text-[11px] text-muted-foreground">
                            {formatForwardFullPath(rf)} → 本入站
                          </div>
                        )}
                        <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                          <span>{formatForwardListen(rf.listen, rf.port, rf.port_end, rf.public_port)}</span>
                          <span>
                            ↑ {fmtBytes(rf.today_up)} · ↓ {fmtBytes(rf.today_down)}
                          </span>
                        </div>
                      </Link>
                    )
                  })
                )}
              </div>
            </>
          )}
        </Card>
    </>
  )
}
