import { useMemo, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AlertTriangle, Info, Plus, RefreshCw, Server } from 'lucide-react'
import { toast } from 'sonner'
import {
  isNodeUpgradable,
  useDeleteNode,
  useNode,
  useNodeMetrics,
  useNodeStatus,
  useResetNodeToken,
  useResyncNode,
  type ResetTokenResponse,
} from '@/api/nodes'
import { useNodeInbounds } from '@/api/inbounds'
import { useForwards } from '@/api/forwards'
import { useKillNodeConns, useNodeConns } from '@/api/conns'
import { useUsers } from '@/api/users'
import { ApiError } from '@/api/http'
import { calcPct, fmtBytes, fmtDuration, fmtPct, fmtRate, fmtTime } from '@/lib/format'
import { isValidNodeAddress, isValidRFC1123Host } from '@/lib/nodeAddress'
import {
  formatInboundListen,
  getInboundLayerTags,
  isCertExpiringSoon,
  summarizeInboundSettings,
} from '@/lib/protocols'
import { formatForwardListen, isDevRelaysEnabled } from '@/lib/relays'
import { Button } from '@/components/ui/button'
import { Badge, ProtocolBadge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle, KpiCard } from '@/components/ui/card'
import { EllipsisCell, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import { ErrorState } from '@/components/ui/error-state'
import { EmptyState } from '@/components/ui/empty-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { Tooltip } from '@/components/ui/tooltip'
import { AreaChart, type SeriesPoint } from '@/components/charts/AreaChart'
import { Sparkline } from '@/components/charts/Sparkline'
import { chooseRateUnit } from '@/components/charts/nice-ticks'
import { TokenReveal } from '@/components/TokenReveal'
import { EditNodeDialog } from '@/components/EditNodeDialog'
import {
  ForwardListenCell,
  ForwardStatusBadge,
  ForwardTargetsCell,
  RelayTargetLink,
} from '@/components/forwards/ForwardShared'
import { ForwardFormDialog } from '@/components/forwards/ForwardFormDialog'
import { NodeInstallCard } from '@/components/nodes/NodeInstallCard'
import { NodeLatencySection } from '@/components/nodes/NodeLatencySection'
import { NodeLogsPanel } from '@/components/nodes/NodeLogsPanel'
import { NodeQuotaCard } from '@/components/nodes/NodeQuotaCard'
import { NodeRoutingCard } from '@/components/nodes/NodeRoutingCard'
import { NodeUpgradeCard } from '@/components/nodes/NodeUpgradeCard'
import { IpWithGeo } from '@/components/IpWithGeo'

export function NodeDetailPage({
  nodeId,
  initialProbeTargetId,
}: {
  nodeId: number
  initialProbeTargetId?: number
}) {
  const navigate = useNavigate()
  const relaysEnabled = isDevRelaysEnabled()
  const [confirmReset, setConfirmReset] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [killTargetId, setKillTargetId] = useState<string | null>(null)
  const [resetResult, setResetResult] = useState<ResetTokenResponse | null>(null)
  const [editNodeOpen, setEditNodeOpen] = useState(false)
  const [createFwdOpen, setCreateFwdOpen] = useState(false)

  const nodeQ = useNode(nodeId)
  const statusQ = useNodeStatus(nodeId)
  const metricsQ = useNodeMetrics(nodeId, 60)
  const inboundsQ = useNodeInbounds(nodeId)
  const nodeForwardsQ = useForwards({ node_id: nodeId })
  const allForwardsQ = useForwards({}, { enabled: relaysEnabled })
  const connsQ = useNodeConns(nodeId, undefined, { enabled: Boolean(nodeQ.data?.online) })
  const usersQ = useUsers()

  const resetToken = useResetNodeToken(nodeId)
  const resyncNode = useResyncNode(nodeId)
  const deleteNode = useDeleteNode()
  const killConn = useKillNodeConns(nodeId)

  const userNameMap = useMemo(() => {
    const map = new Map<number, string>()
    for (const u of usersQ.data?.users ?? []) map.set(u.id, u.name)
    return map
  }, [usersQ.data?.users])

  const { rateData, rateUnit, cpuValues, connValues, maxCpu, maxConns } = useMemo(() => {
    const pts = metricsQ.data?.points ?? []
    if (!pts.length) {
      return {
        rateData: [] as SeriesPoint[],
        rateUnit: 'KiB/s',
        cpuValues: [] as number[],
        connValues: [] as number[],
        maxCpu: 0,
        maxConns: 0,
      }
    }
    const maxBps = Math.max(...pts.map((p) => p.net_rx_bps + p.net_tx_bps), 1)
    const { divisor, unit } = chooseRateUnit(maxBps)
    const series: SeriesPoint[] = pts.map((p) => ({
      label: fmtTime(p.t, 'hm'),
      up: p.net_rx_bps / divisor,
      down: p.net_tx_bps / divisor,
    }))
    const cpus = pts.map((p) => p.cpu_pct)
    const cs = pts.map((p) => p.proxy_conns)
    return {
      rateData: series,
      rateUnit: unit,
      cpuValues: cpus,
      connValues: cs,
      maxCpu: Math.max(...cpus, 0),
      maxConns: Math.max(...cs, 0),
    }
  }, [metricsQ.data?.points])

  if (nodeQ.isLoading) {
    return (
      <div className="flex flex-col gap-5">
        <Skeleton className="h-10 w-64" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-24 w-full" />
          ))}
        </div>
        <Skeleton className="h-56 w-full" />
      </div>
    )
  }

  if (nodeQ.isError || !nodeQ.data) {
    const isNotFound =
      (nodeQ.error instanceof ApiError && nodeQ.error.status === 404) ||
      (!nodeQ.isError && !nodeQ.data)
    if (isNotFound) {
      return (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Server />}
              title="节点不存在"
              description="该节点可能已被删除，或访问的链接无效。"
              action={
                <Button variant="outline" onClick={() => void navigate({ to: '/nodes' })}>
                  返回列表
                </Button>
              }
            />
          </CardContent>
        </Card>
      )
    }
    return (
      <ErrorState
        title="加载节点详情失败"
        message={nodeQ.error instanceof Error ? nodeQ.error.message : '节点无法访问，请稍后重试'}
        onRetry={() => void nodeQ.refetch()}
      />
    )
  }

  const node = nodeQ.data
  const hb = statusQ.data?.heartbeat ?? node.status
  const cfgRes = statusQ.data?.config_result
  const inbounds = inboundsQ.data?.inbounds ?? []
  const conns = connsQ.data?.conns ?? []
  const revOk = node.applied_rev === node.revision
  const memPct = hb ? calcPct(hb.mem_used, hb.mem_total) : null
  const nowSec = Math.floor(Date.now() / 1000)

  const handleResync = async () => {
    try {
      const res = await resyncNode.mutateAsync()
      toast.success(`已重新下发配置（r${res.revision}）`)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'node_offline') {
        toast.error('节点当前离线，无法下发配置')
      } else {
        toast.error(err instanceof ApiError ? err.message : '重新下发配置失败')
      }
    }
  }

  const handleResetToken = async () => {
    try {
      const res = await resetToken.mutateAsync()
      setConfirmReset(false)
      setResetResult(res)
      toast.success('已重置节点令牌')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '重置令牌失败')
    }
  }

  const handleDeleteNode = async () => {
    try {
      await deleteNode.mutateAsync(node.id)
      setConfirmDelete(false)
      toast.success(`已删除节点「${node.name}」`)
      void navigate({ to: '/nodes', replace: true })
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除节点失败')
    }
  }

  const handleKillConn = async () => {
    if (!killTargetId) return
    try {
      await killConn.mutateAsync({ ids: [killTargetId] })
      toast.success(`已断开连接 ${killTargetId}`)
      setKillTargetId(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '断开连接失败')
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 flex flex-wrap items-center gap-2.5 text-[22px] font-bold tracking-[-0.025em]">
            <span>{node.name}</span>
            {node.online ? (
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
            {isNodeUpgradable(node) ? <Badge variant="info">有新版本</Badge> : null}
          </h1>
          <p className="tabular-mono mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[13px] text-muted-foreground">
            {node.address ? (
              <IpWithGeo ip={node.address} />
            ) : (
              <Badge variant="warning">等待 Agent 上报</Badge>
            )}
            {node.relay_address ? (
              <span>（中转专用 {node.relay_address}）</span>
            ) : null}
            {node.reported_ipv4 ? (
              <span className="rounded-[5px] border border-border bg-muted px-1.5 py-0.5 text-[11.5px] text-foreground-secondary">
                上报 IPv4 {node.reported_ipv4}
              </span>
            ) : null}
            {node.reported_ipv6 ? (
              <span className="rounded-[5px] border border-border bg-muted px-1.5 py-0.5 text-[11.5px] text-foreground-secondary">
                上报 IPv6 {node.reported_ipv6}
              </span>
            ) : null}
            <span>
              · Agent {node.agent_version || '—'} · 最近心跳 {fmtTime(node.last_seen_at, 'relative')}
            </span>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" onClick={() => setEditNodeOpen(true)}>
            编辑节点
          </Button>
          <Button
            variant="outline"
            disabled={!node.online || resyncNode.isPending}
            title={!node.online ? '节点离线，无法重新下发配置' : undefined}
            onClick={() => void handleResync()}
          >
            <RefreshCw className={resyncNode.isPending ? 'animate-spin' : ''} />
            重新下发配置
          </Button>
          <Button variant="outline" onClick={() => setConfirmReset(true)}>
            重置令牌
          </Button>
          <Button variant="destructive-outline" onClick={() => setConfirmDelete(true)}>
            删除节点
          </Button>
        </div>
      </div>

      {!isValidRFC1123Host(node.address) ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px] text-destructive">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-[18px] shrink-0" />
            <div>
              <div className="font-semibold">节点地址无效，订阅将无法连接</div>
              <div className="mt-0.5 text-[12px]">
                当前地址「<span className="tabular-mono font-medium">{node.address || '空'}</span>
                」不是合法的域名、IPv4 或 IPv6，请修改为正确的节点地址。
              </div>
            </div>
          </div>
          <Button variant="destructive-outline" size="sm" onClick={() => setEditNodeOpen(true)}>
            立即编辑
          </Button>
        </div>
      ) : !isValidNodeAddress(node.address) ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-3 text-[13px] text-warning-ink">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-[18px] shrink-0" />
            <div>
              <div className="font-semibold">节点地址不是完整域名或 IP，客户端可能无法解析</div>
              <div className="mt-0.5 text-[12px]">
                当前地址「<span className="tabular-mono font-medium">{node.address}</span>
                」为单标签主机名，若用于外部客户端订阅请改为完整域名或公网 IP。
              </div>
            </div>
          </div>
          <Button variant="outline" size="sm" onClick={() => setEditNodeOpen(true)}>
            编辑节点
          </Button>
        </div>
      ) : null}

      {cfgRes && !cfgRes.ok && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px] text-destructive">
          <AlertTriangle className="mt-0.5 size-[18px] shrink-0" />
          <div>
            <div className="font-semibold">配置 r{cfgRes.revision} 应用失败</div>
            {cfgRes.errors?.map((e, i) => (
              <div key={i} className="tabular-mono mt-0.5 text-[12px]">
                [{e.tag}] {e.error}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-2 gap-2.5 md:gap-4 lg:grid-cols-4">
        <KpiCard
          label="实时速率"
          value={node.online && hb ? `↓ ${fmtRate(hb.net_tx_bps)}` : '离线'}
          meta={
            node.online && hb ? (
              <span className="tabular-mono">
                ↑ {fmtRate(hb.net_rx_bps)} · {hb.proxy_conns} 连接
              </span>
            ) : (
              <span>心跳中断</span>
            )
          }
        />
        <KpiCard
          label="CPU / 负载"
          value={node.online && hb ? fmtPct(hb.cpu_pct) : '—'}
          meta={
            <span className="tabular-mono">
              {node.online && hb
                ? `Load ${hb.load1.toFixed(2)} / ${hb.load5.toFixed(2)} / ${hb.load15.toFixed(2)}`
                : '—'}
            </span>
          }
        />
        <KpiCard
          label="内存 / 磁盘"
          value={node.online && memPct !== null ? fmtPct(memPct) : '—'}
          meta={
            <span className="tabular-mono">
              {node.online && hb
                ? `${fmtBytes(hb.mem_used)} / ${fmtBytes(hb.mem_total)} · 盘 ${fmtBytes(hb.disk_used)}`
                : '—'}
            </span>
          }
        />
        <KpiCard
          label="配置版本"
          badge={revOk ? <Badge variant="success">已生效</Badge> : <Badge variant="warning">待同步</Badge>}
          value={
            <>
              r{node.applied_rev}{' '}
              <span className="text-[14px] font-medium text-muted-foreground">/ r{node.revision}</span>
            </>
          }
          meta={
            <span className="tabular-mono">
              运行 {node.online && hb ? fmtDuration(hb.uptime) : '—'}
            </span>
          }
        />
      </div>

      {/* Agent Version & Online Upgrade (F2) */}
      <NodeUpgradeCard node={node} />

      {/* Server Traffic Quota (SQ1) */}
      <NodeQuotaCard node={node} onEditClick={() => setEditNodeOpen(true)} />

      {/* Outbound & Route Set Binding (E2) */}
      <NodeRoutingCard node={node} />

      {/* Real-time Rate Time Series + CPU & Connections Sparklines */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.7fr_1fr]">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>实时速率趋势（近 60 分钟）</CardTitle>
              <CardDescription>按节点心跳采样，悬停查看精确上下行速率</CardDescription>
            </div>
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
          <CardContent>
            {metricsQ.isLoading ? (
              <Skeleton className="h-[224px] w-full" />
            ) : (
              <AreaChart
                data={rateData}
                unit={rateUnit}
                emptyText="暂无近 60 分钟速率采样"
              />
            )}
          </CardContent>
        </Card>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-1">
          <Card>
            <CardHeader>
              <div>
                <CardTitle>CPU 使用率</CardTitle>
                <CardDescription>近 60 分钟心跳采样</CardDescription>
              </div>
              <span className="tabular-mono text-[18px] font-bold">
                {node.online && hb ? fmtPct(hb.cpu_pct) : '—'}
              </span>
            </CardHeader>
            <CardContent className="flex items-center justify-between gap-4">
              <div className="tabular-mono text-[12px] text-muted-foreground">
                峰值 {cpuValues.length ? fmtPct(maxCpu) : '—'}
              </div>
              <Sparkline
                values={cpuValues}
                online={node.online}
                width={140}
                height={36}
                color="var(--chart-up)"
                ariaLabel="近 60 分钟 CPU 使用率趋势"
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div>
                <CardTitle>活跃连接数</CardTitle>
                <CardDescription>近 60 分钟心跳采样</CardDescription>
              </div>
              <span className="tabular-mono text-[18px] font-bold">
                {node.online && hb ? hb.proxy_conns : '—'}
              </span>
            </CardHeader>
            <CardContent className="flex items-center justify-between gap-4">
              <div className="tabular-mono text-[12px] text-muted-foreground">
                峰值 {connValues.length ? maxConns : '—'}
              </div>
              <Sparkline
                values={connValues}
                online={node.online}
                width={140}
                height={36}
                color="var(--chart-down)"
                ariaLabel="近 60 分钟活跃连接数趋势"
              />
            </CardContent>
          </Card>
        </div>
      </div>

      {/* Latency Probes */}
      <NodeLatencySection nodeId={nodeId} initialTargetId={initialProbeTargetId} />

      {/* System Info */}
      <Card>
        <CardHeader>
          <CardTitle>系统信息</CardTitle>
          <span className="tabular-mono text-[12px] text-muted-foreground">
            {node.sysinfo?.hostname || '—'}
          </span>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {[
              { k: '操作系统', v: node.sysinfo?.os || '—', mono: false },
              { k: '内核版本', v: node.sysinfo?.kernel || '—', mono: true },
              { k: '架构', v: node.sysinfo?.arch || '—', mono: true },
              {
                k: '处理器',
                v: node.sysinfo?.cpu_model
                  ? `${node.sysinfo.cpu_model} (${node.sysinfo.cpu_cores ?? 0}c)`
                  : '—',
                mono: false,
              },
              { k: '总内存', v: fmtBytes(node.sysinfo?.mem_total), mono: true },
              { k: '总磁盘', v: fmtBytes(node.sysinfo?.disk_total), mono: true },
            ].map((item) => (
              <div key={item.k} className="rounded-[6px] border border-border bg-muted px-3 py-2.5">
                <div className="text-[11px] text-muted-foreground">{item.k}</div>
                <div className={`mt-0.5 text-[13px] font-semibold break-words ${item.mono ? 'tabular-mono' : ''}`}>
                  {item.v}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Node Inbounds */}
      <Card>
        <CardHeader>
          <CardTitle>该节点入站（{inbounds.length}）</CardTitle>
          <Link to="/inbounds" className="text-[12px] text-primary-ink hover:underline">
            入站管理 →
          </Link>
        </CardHeader>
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
              {inbounds.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                    该节点暂无入站配置
                  </TableCell>
                </TableRow>
              ) : (
                inbounds.map((ib) => {
                  const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
                  const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
                  const certWarn = Boolean(
                    ib.cert_info && isCertExpiringSoon(ib.cert_info.not_after),
                  )
                  return (
                    <TableRow key={ib.id}>
                      <TableCell className="tabular-mono whitespace-nowrap font-semibold">
                        <Link
                          to="/inbounds/$inboundId"
                          params={{ inboundId: String(ib.id) }}
                          className="text-foreground hover:text-primary-ink hover:underline"
                        >
                          {ib.tag}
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
                        {summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {ib.all_users ? '全部用户' : `${ib.user_ids.length} 名指定用户`}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {ib.access_log ? <Badge variant="info">开启</Badge> : <span className="text-muted-foreground">关闭</span>}
                      </TableCell>
                    </TableRow>
                  )
                })
              )}
            </TableBody>
          </Table>
        </div>
        <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
          {inbounds.length === 0 ? (
            <p className="m-0 py-4 text-center text-[13px] text-muted-foreground">该节点暂无入站配置</p>
          ) : (
            inbounds.map((ib) => {
              const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
              const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
              return (
                <div key={ib.id} className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <strong className="tabular-mono text-[13px]">{ib.tag}</strong>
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
                </div>
              )
            })
          )}
        </div>
      </Card>

      {/* Node Forwards & Relays */}
      {(() => {
        const nodeFwds = nodeForwardsQ.data?.forwards ?? []
        const hostedRelays = node.relays_hosted ?? nodeFwds.filter((f) => f.kind === 'relay')
        const inboundRelays =
          node.relays_inbound ??
          (allForwardsQ.data?.forwards ?? []).filter(
            (f) => f.kind === 'relay' && f.relay_inbound?.node_id === nodeId,
          )
        const genericFwds = relaysEnabled
          ? nodeFwds.filter((f) => f.kind !== 'relay')
          : nodeFwds

        return (
          <>
            {relaysEnabled && (
              <>
                <Card>
                  <CardHeader>
                    <div className="flex items-center gap-2">
                      <CardTitle>本节点承载的中转入口（{hostedRelays.length}）</CardTitle>
                      <Link to="/forwards" className="text-[12px] text-primary-ink hover:underline">
                        全部中转 →
                      </Link>
                    </div>
                  </CardHeader>
                  <div className="hidden md:block">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>名称</TableHead>
                          <TableHead>监听</TableHead>
                          <TableHead>指向落地入站</TableHead>
                          <TableHead>今日流量</TableHead>
                          <TableHead>状态</TableHead>
                          <TableHead className="text-right">操作</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {hostedRelays.length === 0 ? (
                          <TableRow>
                            <TableCell colSpan={6} className="py-6 text-center text-muted-foreground">
                              本节点暂未承载中转入口
                            </TableCell>
                          </TableRow>
                        ) : (
                          hostedRelays.map((f) => (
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
                                <RelayTargetLink forward={f} />
                              </TableCell>
                              <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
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
                          ))
                        )}
                      </TableBody>
                    </Table>
                  </div>
                </Card>

                <Card>
                  <CardHeader>
                    <div>
                      <CardTitle>指向本节点入站的中转（{inboundRelays.length}）</CardTitle>
                      <CardDescription>其他节点经中转入口将流量转发至本节点的代理入站</CardDescription>
                    </div>
                  </CardHeader>
                  <div className="hidden md:block">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>中转节点</TableHead>
                          <TableHead>中转监听</TableHead>
                          <TableHead>目标入站</TableHead>
                          <TableHead>今日流量</TableHead>
                          <TableHead>状态</TableHead>
                          <TableHead className="text-right">操作</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {inboundRelays.length === 0 ? (
                          <TableRow>
                            <TableCell colSpan={6} className="py-6 text-center text-muted-foreground">
                              暂无指向本节点入站的中转入口
                            </TableCell>
                          </TableRow>
                        ) : (
                          inboundRelays.map((f) => (
                            <TableRow key={f.id}>
                              <TableCell className="whitespace-nowrap">
                                <Link
                                  to="/nodes/$nodeId"
                                  params={{ nodeId: String(f.node_id) }}
                                  className="font-semibold text-primary-ink hover:underline"
                                >
                                  {f.node_name}
                                </Link>
                              </TableCell>
                              <TableCell className="whitespace-nowrap">
                                <ForwardListenCell listen={f.listen} port={f.port} network={f.network} />
                              </TableCell>
                              <TableCell className="whitespace-nowrap">
                                {f.relay_inbound ? (
                                  <Link
                                    to="/inbounds/$inboundId"
                                    params={{ inboundId: String(f.relay_inbound.id) }}
                                    className="tabular-mono font-semibold text-primary-ink hover:underline"
                                  >
                                    {f.relay_inbound.tag || f.relay_inbound.name || `#${f.relay_inbound.id}`}{' '}
                                    :{f.relay_inbound.port}
                                  </Link>
                                ) : (
                                  '—'
                                )}
                              </TableCell>
                              <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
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
                          ))
                        )}
                      </TableBody>
                    </Table>
                  </div>
                </Card>
              </>
            )}

            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <CardTitle>
                    {relaysEnabled ? `本节点通用转发（${genericFwds.length}）` : `该节点端口转发（${genericFwds.length}）`}
                  </CardTitle>
                  <Link to="/forwards" className="text-[12px] text-primary-ink hover:underline">
                    全部转发 →
                  </Link>
                </div>
                <Button variant="outline" size="sm" onClick={() => setCreateFwdOpen(true)}>
                  <Plus />
                  添加转发
                </Button>
              </CardHeader>
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>名称</TableHead>
                      <TableHead>监听</TableHead>
                      <TableHead>目标 / 均衡</TableHead>
                      <TableHead>今日流量</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {genericFwds.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={6} className="py-6 text-center text-muted-foreground">
                          该节点暂无端口转发规则
                        </TableCell>
                      </TableRow>
                    ) : (
                      genericFwds.map((f) => (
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
                          <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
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
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
              <div className="flex flex-col gap-2 p-3 md:hidden">
                {genericFwds.length === 0 ? (
                  <p className="m-0 py-4 text-center text-[13px] text-muted-foreground">
                    该节点暂无端口转发规则
                  </p>
                ) : (
                  genericFwds.map((f) => (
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
                  ))
                )}
              </div>
            </Card>
          </>
        )
      })()}

      <EditNodeDialog open={editNodeOpen} onOpenChange={setEditNodeOpen} node={node} />

      <ForwardFormDialog
        open={createFwdOpen}
        onOpenChange={setCreateFwdOpen}
        defaultNodeId={nodeId}
      />

      {/* Active Connections */}
      <Card>
        <CardHeader>
          <CardTitle>当前实时连接（{conns.length}）</CardTitle>
          <Link to="/connections" className="text-[12px] text-primary-ink hover:underline">
            全部连接 →
          </Link>
        </CardHeader>
        {!node.online ? (
          <CardContent className="py-8 text-center text-[13px] text-muted-foreground">
            节点离线，无法拉取实时连接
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
                    <TableHead>已传输流量</TableHead>
                    <TableHead>时长</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {conns.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                        暂无活跃连接
                      </TableCell>
                    </TableRow>
                  ) : (
                    conns.map((c) => (
                      <TableRow key={c.id}>
                        <TableCell className="whitespace-nowrap font-semibold">
                          {userNameMap.get(c.user_id) ?? `用户 #${c.user_id}`}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap">{c.inbound_tag}</TableCell>
                        <TableCell>
                          <EllipsisCell text={c.destination} className="tabular-mono" />
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap">
                          ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap">
                          {fmtDuration(Math.max(0, nowSec - c.start))}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <Button
                            variant="destructive-outline"
                            size="xs"
                            onClick={() => setKillTargetId(c.id)}
                          >
                            断开
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
            <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
              {conns.length === 0 ? (
                <p className="m-0 py-4 text-center text-[13px] text-muted-foreground">暂无活跃连接</p>
              ) : (
                conns.map((c) => (
                  <div key={c.id} className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3">
                    <div className="flex items-center justify-between gap-2">
                      <strong className="text-[13px]">{userNameMap.get(c.user_id) ?? `用户 #${c.user_id}`}</strong>
                      <span className="tabular-mono text-[12px] text-muted-foreground">{c.inbound_tag}</span>
                    </div>
                    <div className="tabular-mono truncate text-[12px]" title={c.destination}>
                      {c.destination}
                    </div>
                    <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                      <span>
                        ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                      </span>
                      <Button variant="destructive-outline" size="xs" onClick={() => setKillTargetId(c.id)}>
                        断开
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </>
        )}
      </Card>

      {/* Agent Live Logs (M8 SSE) */}
      <NodeLogsPanel nodeId={node.id} nodeOnline={node.online} />

      {/* Agent Install / Uninstall Command Card (M8 / NS1) */}
      <NodeInstallCard
        token={node.token}
        installCommand={node.install_command}
        installCommandInsecure={node.install_command_insecure}
        uninstallCommand={node.uninstall_command}
        masterUrlConfigured={node.master_url_configured}
        nodeOnline={node.online}
      />

      <ConfirmDialog
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title="重置节点令牌"
        description={`确定重置「${node.name}」的节点令牌吗？旧令牌将立即失效，当前在线 Agent 会断开连接。`}
        confirmLabel="确认重置"
        loading={resetToken.isPending}
        onConfirm={() => void handleResetToken()}
      />

      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title="删除节点"
        description={`确定删除节点「${node.name}」吗？该节点关联的入站配置将一并移除，此操作不可撤销。`}
        confirmLabel="确认删除"
        loading={deleteNode.isPending}
        onConfirm={() => void handleDeleteNode()}
      />

      <ConfirmDialog
        open={killTargetId !== null}
        onOpenChange={(open) => {
          if (!open) setKillTargetId(null)
        }}
        title="断开实时连接"
        description={`确定强制断开连接 ${killTargetId ?? ''} 吗？`}
        confirmLabel="断开连接"
        loading={killConn.isPending}
        onConfirm={() => void handleKillConn()}
      />

      <Dialog
        open={resetResult !== null}
        onOpenChange={(open) => {
          if (!open) setResetResult(null)
        }}
        wide
        title={`节点「${node.name}」新令牌已生成`}
        footer={
          <Button variant="default" onClick={() => setResetResult(null)}>
            我已保存，关闭
          </Button>
        }
      >
        {resetResult && (
          <TokenReveal
            token={resetResult.token}
            installCommand={resetResult.install_command}
            installCommandInsecure={resetResult.install_command_insecure}
            uninstallCommand={resetResult.uninstall_command}
            masterUrlConfigured={resetResult.master_url_configured}
          />
        )}
      </Dialog>
    </div>
  )
}
