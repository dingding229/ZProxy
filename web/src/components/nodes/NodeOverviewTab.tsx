import { Link } from '@tanstack/react-router'
import type { Heartbeat, NodeItem } from '@/api/nodes'
import type { Inbound } from '@/api/types'
import { fmtBytes, fmtPct } from '@/lib/format'
import { formatInboundListen } from '@/lib/protocols'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { Sparkline } from '@/components/charts/Sparkline'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { NodeLatencySection } from './NodeLatencySection'

export function NodeOverviewTab({
  node,
  hb,
  metricsLoading,
  rateData,
  rateUnit,
  cpuValues,
  connValues,
  maxCpu,
  maxConns,
  inbounds,
  initialProbeTargetId,
  onViewAllInbounds,
}: {
  node: NodeItem
  hb: Heartbeat | null | undefined
  metricsLoading: boolean
  rateData: SeriesPoint[]
  rateUnit: string
  cpuValues: number[]
  connValues: number[]
  maxCpu: number
  maxConns: number
  inbounds: Inbound[]
  initialProbeTargetId?: number
  onViewAllInbounds: () => void
}) {
  return (
    <div className="flex flex-col gap-4">
      {/* 速率趋势 + 下方紧凑 CPU & 连接数迷你折线 */}
      <Card>
        <CardHeader>
          <CardTitle>速率趋势（近 60 分钟）</CardTitle>
          <div className="flex items-center gap-3.5 text-[12px] text-muted-foreground">
            <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
              <span className="inline-block size-2.5 rounded-[3px] bg-chart-down" />
              下行
            </span>
            <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
              <span className="inline-block size-2.5 rounded-[3px] bg-chart-up" />
              上行
            </span>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {metricsLoading ? (
            <Skeleton className="h-[210px] w-full" />
          ) : (
            <AreaChart
              data={rateData}
              unit={rateUnit}
              emptyText="暂无近 60 分钟速率采样"
            />
          )}

          <div className="grid grid-cols-1 gap-3 border-t border-border pt-3.5 sm:grid-cols-2 lg:grid-cols-4">
            <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3 py-2">
              <div className="min-w-0">
                <div className="text-[11px] text-muted-foreground">CPU 使用率</div>
                <div className="tabular-mono mt-0.5 flex items-baseline gap-2">
                  <span className="text-[15px] font-bold text-foreground">
                    {node.online && hb ? fmtPct(hb.cpu_pct) : '—'}
                  </span>
                  <span className="text-[11px] text-muted-foreground">
                    峰值 {cpuValues.length ? fmtPct(maxCpu) : '—'}
                  </span>
                </div>
              </div>
              <Sparkline
                values={cpuValues}
                online={node.online}
                width={96}
                height={28}
                color="var(--chart-up)"
                ariaLabel="近 60 分钟 CPU 使用率趋势"
              />
            </div>

            <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3 py-2">
              <div className="min-w-0">
                <div className="text-[11px] text-muted-foreground">活跃连接数</div>
                <div className="tabular-mono mt-0.5 flex items-baseline gap-2">
                  <span className="text-[15px] font-bold text-foreground">
                    {node.online && hb ? hb.proxy_conns : '—'}
                  </span>
                  <span className="text-[11px] text-muted-foreground">
                    峰值 {connValues.length ? maxConns : '—'}
                  </span>
                </div>
              </div>
              <Sparkline
                values={connValues}
                online={node.online}
                width={96}
                height={28}
                color="var(--chart-down)"
                ariaLabel="近 60 分钟活跃连接数趋势"
              />
            </div>

            <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3 py-2" data-testid="node-access-log-usage">
              <div className="min-w-0">
                <div className="text-[11px] text-muted-foreground">访问日志占用</div>
                <div className="tabular-mono mt-0.5 flex items-baseline gap-2">
                  {node.online && hb ? (
                    <>
                      <span className="text-[15px] font-bold text-foreground">
                        {fmtBytes(hb.access_log_bytes ?? 0)}
                      </span>
                      <span className="text-[11px] text-muted-foreground">
                        {hb.access_log_days ?? 0} 天
                      </span>
                    </>
                  ) : (
                    <span className="text-[15px] font-bold text-foreground">—</span>
                  )}
                </div>
              </div>
            </div>

            <div
              className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3 py-2"
              data-testid="node-access-control-mode"
            >
              <div className="min-w-0">
                <div className="text-[11px] text-muted-foreground">访问控制模式</div>
                <div className="mt-0.5 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  {(() => {
                    const applied =
                      node.access_control_applied_mode ?? node.access_control_effective_mode ?? 'unknown'
                    const desiredLabel =
                      node.access_control_desired_mode === 'remote_dns_compat' ? '远端 DNS 兼容' : '严格模式'
                    if (applied === 'unknown') {
                      return (
                        <>
                          <span className="text-[14px] font-bold text-muted-foreground">未知</span>
                          <span className="text-[11px] text-muted-foreground">
                            期望：{desiredLabel}（节点离线或未下发最新配置）
                          </span>
                        </>
                      )
                    }
                    if (applied === 'remote_dns_compat') {
                      return (
                        <>
                          <span className="text-[14px] font-bold text-foreground">远端 DNS 兼容</span>
                          {node.access_control_applied_rev ? (
                            <span className="text-[11px] text-muted-foreground">
                              已下发 rev {node.access_control_applied_rev}
                            </span>
                          ) : null}
                        </>
                      )
                    }
                    return (
                      <>
                        <span className="text-[14px] font-bold text-foreground">严格模式</span>
                        {node.access_control_applied_rev ? (
                          <span className="text-[11px] text-muted-foreground">
                            已下发 rev {node.access_control_applied_rev}
                          </span>
                        ) : null}
                      </>
                    )
                  })()}
                </div>
                {(() => {
                  const caps = node.capabilities ?? []
                  const hasSnell = caps.includes('snell.v1')
                  if (!hasSnell || !node.online) return null
                  const st = node.status?.snell_sniff_status
                  const hasTCP = st ? st.supported_tcp : caps.includes('snell.sniff.v1')
                  const hasUDP = st ? st.supported_udp : caps.includes('snell.sniff_udp.v1')
                  const supportedLabel = hasTCP && hasUDP
                    ? 'TCP + UDP'
                    : hasTCP
                      ? '仅 TCP（UDP TPROXY 不可用）'
                      : '未支持（需 Agent 1.0.2+）'
                  let runtimeLabel = ''
                  if (st && hasTCP) {
                    if (st.active_tcp && st.active_udp) {
                      runtimeLabel = '运行中（TCP + UDP）'
                    } else if (st.active_tcp) {
                      runtimeLabel = hasUDP ? '运行中（仅 TCP，UDP 已降级）' : '运行中（仅 TCP）'
                    } else {
                      runtimeLabel = '待命中（无生效协议规则）'
                    }
                  }
                  return (
                    <div className="mt-1 flex flex-col gap-0.5 text-[11px] text-muted-foreground">
                      <div>
                        Snell 协议识别：{supportedLabel}
                        {runtimeLabel ? ` · ${runtimeLabel}` : ''}
                      </div>
                      {st?.last_error ? (
                        <div className="text-warning truncate" title={st.last_error}>
                          最近异常：{st.last_error}
                        </div>
                      ) : null}
                    </div>
                  )
                })()}
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* 本节点入站精简列表 */}
      <Card>
        <CardHeader>
          <CardTitle>本节点入站（{inbounds.length}）</CardTitle>
          {inbounds.length > 0 ? (
            <button
              type="button"
              onClick={onViewAllInbounds}
              className="cursor-pointer text-[12px] text-primary-ink hover:underline"
            >
              查看详情与转发 →
            </button>
          ) : null}
        </CardHeader>
        <CardContent>
          {inbounds.length === 0 ? (
            <div className="flex items-center justify-between gap-2 text-[13px] text-muted-foreground">
              <span>暂无入站</span>
              <Link to="/inbounds" className="text-[12px] font-medium text-primary-ink hover:underline">
                新建入站 →
              </Link>
            </div>
          ) : (
            <div className="flex flex-col divide-y divide-border">
              {inbounds.map((ib) => {
                const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings, ib.public_port)
                return (
                  <Link
                    key={ib.id}
                    to="/inbounds/$inboundId"
                    params={{ inboundId: String(ib.id) }}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5 first:pt-0 last:pb-0 hover:text-primary-ink"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="tabular-mono truncate text-[13px] font-semibold text-foreground">
                        {ib.tag}
                      </span>
                      <ProtocolBadge protocol={ib.protocol} />
                      {!ib.enabled && <Badge variant="default">已停用</Badge>}
                    </div>
                    <div className="flex items-center gap-3 text-[12px] text-muted-foreground">
                      <span className="tabular-mono font-medium text-foreground">{listen.primary}</span>
                    </div>
                  </Link>
                )
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 延迟与丢包 */}
      <NodeLatencySection nodeId={node.id} initialTargetId={initialProbeTargetId} />

      {/* 系统信息（只读，紧凑两列） */}
      <Card>
        <CardHeader>
          <CardTitle>系统信息</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {[
              { k: '主机名', v: node.sysinfo?.hostname || '—', mono: true },
              { k: '操作系统', v: node.sysinfo?.os || '—', mono: false },
              { k: '内核版本', v: node.sysinfo?.kernel || '—', mono: true },
              { k: '架构', v: node.sysinfo?.arch || '—', mono: true },
              {
                k: 'CPU',
                v: node.sysinfo?.cpu_model
                  ? `${node.sysinfo.cpu_model} (${node.sysinfo.cpu_cores ?? 0}c)`
                  : '—',
                mono: false,
              },
              { k: '总内存', v: fmtBytes(node.sysinfo?.mem_total), mono: true },
              { k: '总磁盘', v: fmtBytes(node.sysinfo?.disk_total), mono: true },
            ].map((item) => (
              <div
                key={item.k}
                className="flex items-center justify-between gap-3 rounded-[6px] border border-border bg-muted px-3 py-2 text-[12.5px]"
              >
                <span className="shrink-0 text-muted-foreground">{item.k}</span>
                <span
                  className={`truncate text-right font-semibold text-foreground ${item.mono ? 'tabular-mono' : ''}`}
                  title={item.v}
                >
                  {item.v}
                </span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
