import { Link } from '@tanstack/react-router'
import { Plus } from 'lucide-react'
import type { Forward } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import { formatForwardListen } from '@/lib/relays'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  ForwardListenCell,
  ForwardStatusBadge,
  ForwardTargetsCell,
  RelayTargetLink,
} from '@/components/forwards/ForwardShared'

export function NodeForwardsCards({
  genericFwds,
  hostedRelays,
  inboundRelays,
  forwardMap,
  onCreateForward,
}: {
  genericFwds: Forward[]
  hostedRelays: Forward[]
  inboundRelays: Forward[]
  forwardMap?: Map<number, Forward>
  onCreateForward: () => void
}) {
  return (
    <>
      {/* 2. 通用转发 */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <CardTitle>{`通用转发（${genericFwds.length}）`}</CardTitle>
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
                          title={f.name}
                          className="block max-w-[200px] truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                        >
                          {f.name}
                        </Link>
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <ForwardListenCell listen={f.listen} port={f.port} publicPort={f.public_port} network={f.network} />
                      </TableCell>
                      <TableCell>
                        <ForwardTargetsCell forward={f} forwardMap={forwardMap} />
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
                      {formatForwardListen(f.listen, f.port, undefined, f.public_port)} · {f.network.toUpperCase()}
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
      <Card>
            <CardHeader>
              <CardTitle>本服务器承载的转发（{hostedRelays.length}）</CardTitle>
              <Link to="/forwards" className="text-[12px] text-primary-ink hover:underline">
                全部转发 →
              </Link>
            </CardHeader>
            {hostedRelays.length === 0 ? (
              <CardContent className="py-3.5 text-[13px] text-muted-foreground">
                本服务器暂未承载转发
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
                              className="line-clamp-2 break-words font-semibold leading-snug text-foreground hover:text-primary-ink hover:underline"
                              title={f.name}
                            >
                              {f.name}
                            </Link>
                          </TableCell>
                          <TableCell>
                            <ForwardListenCell
                              listen={f.listen}
                              port={f.port}
                              portEnd={f.port_end}
                              publicPort={f.public_port}
                              network={f.network}
                            />
                          </TableCell>
                          <TableCell>
                            <RelayTargetLink forward={f} forwardMap={forwardMap} />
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
                    <div
                      key={f.id}
                      className="flex flex-col gap-1.5 rounded-[8px] border border-border p-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <Link
                          to="/forwards/$forwardId"
                          params={{ forwardId: String(f.id) }}
                          className="min-w-0 break-words text-[13px] font-semibold leading-snug text-foreground hover:text-primary-ink"
                          title={f.name}
                        >
                          {f.name}
                        </Link>
                        <span className="shrink-0">
                          <ForwardStatusBadge forward={f} />
                        </span>
                      </div>
                      <div className="text-[12px]">
                        <RelayTargetLink forward={f} forwardMap={forwardMap} />
                      </div>
                      <div className="tabular-mono text-[12px] text-muted-foreground">
                        {formatForwardListen(f.listen, f.port, f.port_end, f.public_port)} · ↑ {fmtBytes(f.today_up)} · ↓ {fmtBytes(f.today_down)}
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>指向本服务器入站的转发（{inboundRelays.length}）</CardTitle>
            </CardHeader>
            {inboundRelays.length === 0 ? (
              <CardContent className="py-3.5 text-[13px] text-muted-foreground">
                暂无指向本服务器入站的转发
              </CardContent>
            ) : (
              <>
                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>转发服务器</TableHead>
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
                              publicPort={f.public_port}
                              network={f.network}
                            />
                          </TableCell>
                          <TableCell>
                            {f.relay_inbound ? (
                              <Link
                                to="/inbounds/$inboundId"
                                params={{ inboundId: String(f.relay_inbound.id) }}
                                className="block truncate font-semibold text-primary-ink hover:underline"
                              >
                                {f.relay_inbound.name || f.relay_inbound.tag || `#${f.relay_inbound.id}`}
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
                        {formatForwardListen(f.listen, f.port, f.port_end, f.public_port)} →{' '}
                        {f.relay_inbound
                          ? `${f.relay_inbound.name || f.relay_inbound.tag || `#${f.relay_inbound.id}`}${f.relay_inbound.port > 0 ? ` :${f.relay_inbound.port}` : ''}`
                          : '—'}
                      </div>
                    </Link>
                  ))}
                </div>
              </>
            )}
          </Card>
    </>
  )
}
