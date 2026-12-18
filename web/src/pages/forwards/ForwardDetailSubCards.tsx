import { ConnSource } from '@/components/ConnDisplay'
import { infrastructureLabel } from '@/lib/connDisplay'
import { Link } from '@tanstack/react-router'
import type { AggregatedConn, Forward, ForwardConnLog, TargetHealth } from '@/api/types'
import { fmtBytes, fmtDuration, fmtTime } from '@/lib/format'
import {
  FORWARD_HEALTH_ERROR_ZH,
  getLatencyBadgeVariant,
  getLatencyToneClass,
  isUdpOnlyForward,
} from '@/lib/relays'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { IpWithGeo } from '@/components/IpWithGeo'

export function ForwardTargetHealthCard({
  fwd,
  isRelay,
  showWeight,
  hMap,
  onOpenEdit,
}: {
  fwd: Forward
  isRelay: boolean
  showWeight: boolean
  hMap: Map<string, TargetHealth>
  onOpenEdit: () => void
}) {
  const isUdpOnly = isUdpOnlyForward(fwd)
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>
            {isRelay ? '落地目标健康状态' : `目标健康状态（${fwd.targets.length}）`}
          </CardTitle>
          <CardDescription>
            {!fwd.health_check
              ? '当前未开启健康检查，所有目标均参与转发'
              : isUdpOnly
                ? '纯 UDP 转发每 10 秒仅执行 DNS 解析检查，不探测目标端口往返延迟'
                : 'Agent 每 10 秒探测一次，连续 2 次失败判为异常，1 次成功恢复'}
          </CardDescription>
        </div>
        {isRelay && fwd.relay_inbound ? (
          <Link to="/inbounds/$inboundId" params={{ inboundId: String(fwd.relay_inbound.id) }}>
            <Button variant="outline" size="sm">
              查看落地入站 →
            </Button>
          </Link>
        ) : (
          <Button variant="outline" size="sm" onClick={onOpenEdit}>
            管理目标
          </Button>
        )}
      </CardHeader>
      <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>顺序</TableHead>
              <TableHead>目标地址</TableHead>
              {showWeight && <TableHead className="text-right">权重</TableHead>}
              <TableHead>健康状态</TableHead>
              <TableHead className="text-right">延迟</TableHead>
              <TableHead>最后检查</TableHead>
              <TableHead>错误原因</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {fwd.targets.map((t, idx) => {
              const h = hMap.get(t.addr)
              const errText =
                h && !h.ok && h.error
                  ? `${FORWARD_HEALTH_ERROR_ZH[h.error] ?? h.error} (${h.error})`
                  : '—'
              return (
                <TableRow key={`${t.addr}-${idx}`}>
                  <TableCell className="tabular-mono whitespace-nowrap text-muted-foreground">
                    #{idx + 1}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap font-semibold">
                    {t.addr}
                  </TableCell>
                  {showWeight && (
                    <TableCell className="tabular-mono whitespace-nowrap text-right">
                      {t.weight || 1}
                    </TableCell>
                  )}
                  <TableCell className="whitespace-nowrap">
                    {!fwd.health_check ? (
                      <Badge>未开启</Badge>
                    ) : !h ? (
                      <Badge>{fwd.no_assigned_users ? '未分配用户，暂不探测' : '等待探测'}</Badge>
                    ) : h.ok ? (
                      <Badge variant="success">
                        <StatusDot variant="success" />
                        健康
                      </Badge>
                    ) : (
                      <Badge variant="destructive">
                        <StatusDot variant="destructive" />
                        异常
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap text-right">
                    {h && h.ok ? (
                      isUdpOnly ? (
                        <span className="text-muted-foreground">仅 DNS 检查</span>
                      ) : (
                        <span className={`font-semibold ${getLatencyToneClass(h.latency_ms)}`}>
                          {h.latency_ms} ms
                        </span>
                      )
                    ) : (
                      '—'
                    )}
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-muted-foreground">
                    {h?.checked_at ? fmtTime(h.checked_at, 'relative') : '—'}
                  </TableCell>
                  <TableCell
                    className={
                      h && !h.ok
                        ? 'whitespace-nowrap font-medium text-destructive'
                        : 'whitespace-nowrap text-muted-foreground'
                    }
                  >
                    {errText}
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </div>
      <div className="flex flex-col gap-2 p-3 md:hidden">
        {fwd.targets.map((t, idx) => {
          const h = hMap.get(t.addr)
          return (
            <div key={`${t.addr}-${idx}`} className="rounded-[8px] border border-border bg-muted p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="tabular-mono text-[13px] font-semibold">
                  #{idx + 1} {t.addr}
                </span>
                {!fwd.health_check ? (
                  <Badge>未开启</Badge>
                ) : !h ? (
                  <Badge>{fwd.no_assigned_users ? '未分配用户，暂不探测' : '等待探测'}</Badge>
                ) : h.ok ? (
                  isUdpOnly ? (
                    <Badge>仅 DNS 检查</Badge>
                  ) : (
                    <Badge variant={getLatencyBadgeVariant(h.latency_ms)}>{h.latency_ms} ms</Badge>
                  )
                ) : (
                  <Badge variant="destructive">异常</Badge>
                )}
              </div>
              <div className="mt-1 flex items-center justify-between text-[12px] text-muted-foreground">
                <span>
                  {showWeight ? `权重 ${t.weight || 1} · ` : ''}
                  {h?.checked_at ? fmtTime(h.checked_at, 'relative') : '未探测'}
                </span>
                <span className={h && !h.ok ? 'text-destructive' : ''}>
                  {h && !h.ok ? FORWARD_HEALTH_ERROR_ZH[h.error] ?? h.error : '正常'}
                </span>
              </div>
            </div>
          )
        })}
      </div>
    </Card>
  )
}

export function ForwardLiveAndLogsCards({
  fwd,
  liveConns,
  logs,
  logsLoading,
  hasMoreLogs,
  canGoNewer,
  onNewerLogs,
  onOlderLogs,
  onKillConn,
}: {
  fwd: Forward
  liveConns: AggregatedConn[]
  logs: ForwardConnLog[]
  logsLoading: boolean
  hasMoreLogs: boolean
  canGoNewer: boolean
  onNewerLogs: () => void
  onOlderLogs: () => void
  onKillConn: (connId: string) => void
}) {
  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>在线连接（{liveConns.length}）</CardTitle>
          <span className="tabular-mono text-[12px] text-muted-foreground">Tag: {fwd.tag}</span>
        </CardHeader>
        <div className="hidden md:block">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>来源地址</TableHead>
                <TableHead>协议</TableHead>
                <TableHead>选中目标</TableHead>
                <TableHead className="text-right">时长</TableHead>
                <TableHead className="text-right">已传输流量</TableHead>
                <TableHead className="text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {liveConns.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                    当前无活跃转发连接
                  </TableCell>
                </TableRow>
              ) : (
                liveConns.map((c) => {
                  const dur = Math.max(0, Math.floor(Date.now() / 1000) - c.start)
                  return (
                    <TableRow key={c.id}>
                      <TableCell className="tabular-mono whitespace-nowrap"><ConnSource conn={c}>{c.source}</ConnSource></TableCell>
                      <TableCell className="whitespace-nowrap">
                        <Badge>{c.network.toUpperCase()}</Badge>
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap">{c.destination}</TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right">
                        {fmtDuration(dur)}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-right">
                        ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-right">
                        <Button
                          variant="ghost"
                          size="sm"
                          className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                          onClick={() => onKillConn(c.id)}
                        >
                          断开
                        </Button>
                      </TableCell>
                    </TableRow>
                  )
                })
              )}
            </TableBody>
          </Table>
        </div>
        <div className="flex flex-col gap-2 p-3 md:hidden">
          {liveConns.length === 0 ? (
            <div className="py-4 text-center text-[13px] text-muted-foreground">当前无活跃转发连接</div>
          ) : (
            liveConns.map((c) => (
              <div key={c.id} className="rounded-[8px] border border-border bg-muted p-3 text-[12px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="tabular-mono font-semibold"><ConnSource conn={c}>{c.source}</ConnSource></span>
                  <Badge>{c.network.toUpperCase()}</Badge>
                </div>
                <div className="tabular-mono mt-1 text-muted-foreground">→ {c.destination}</div>
                <div className="tabular-mono mt-1.5 flex items-center justify-between text-muted-foreground">
                  <span>
                    ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                  </span>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-destructive"
                    onClick={() => onKillConn(c.id)}
                  >
                    断开
                  </Button>
                </div>
              </div>
            ))
          )}
        </div>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>连接日志</CardTitle>
            <CardDescription>
              {fwd.conn_log
                ? '按时间倒序分页，支持来源 IP 归属地与 ASN 悬停查看'
                : '连接日志未开启，可在编辑规则中开启'}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" disabled={!canGoNewer} onClick={onNewerLogs}>
              较新记录
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={!hasMoreLogs || logs.length === 0}
              onClick={onOlderLogs}
            >
              更早记录 →
            </Button>
          </div>
        </CardHeader>
        <div className="hidden md:block">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>时间</TableHead>
                <TableHead>来源 IP</TableHead>
                <TableHead>IP 归属地</TableHead>
                <TableHead>协议</TableHead>
                <TableHead>目标</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {logsLoading ? (
                <TableRow>
                  <TableCell colSpan={5}>
                    <Skeleton className="h-8 w-full" />
                  </TableCell>
                </TableRow>
              ) : logs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                    暂无连接日志记录
                  </TableCell>
                </TableRow>
              ) : (
                logs.map((l) => (
                  <TableRow key={l.id}>
                    <TableCell className="tabular-mono whitespace-nowrap text-muted-foreground">
                      {fmtTime(l.ts, 'full')}
                    </TableCell>
                    <TableCell className="tabular-mono whitespace-nowrap">{infrastructureLabel(l) || l.source}</TableCell>
                    <TableCell className="whitespace-nowrap">
                      {!infrastructureLabel(l) && <IpWithGeo ip={l.source} geoOnly />}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <Badge>{l.network.toUpperCase()}</Badge>
                    </TableCell>
                    <TableCell className="tabular-mono whitespace-nowrap">{l.target}</TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
        <div className="flex flex-col gap-2 p-3 md:hidden">
          {logs.length === 0 ? (
            <div className="py-4 text-center text-[13px] text-muted-foreground">暂无连接日志记录</div>
          ) : (
            logs.map((l) => (
              <div key={l.id} className="rounded-[8px] border border-border bg-muted p-3 text-[12px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="tabular-mono font-semibold">{infrastructureLabel(l) || l.source}</span>
                  <Badge>{l.network.toUpperCase()}</Badge>
                </div>
                <div className="tabular-mono mt-1 flex items-center justify-between text-muted-foreground">
                  <span>→ {l.target}</span>
                  <span>{fmtTime(l.ts, 'hm')}</span>
                </div>
                <div className="mt-0.5 text-[11px] text-muted-foreground">
                  {!infrastructureLabel(l) && <IpWithGeo ip={l.source} geoOnly />}
                </div>
              </div>
            ))
          )}
        </div>
      </Card>
    </>
  )
}
