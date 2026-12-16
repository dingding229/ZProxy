import { Fragment, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ChevronDown, ChevronRight, Info } from 'lucide-react'
import {
  useTrafficInbounds,
  useTrafficUsers,
  type TrafficQueryParams,
} from '@/api/traffic'
import { fmtBytes } from '@/lib/format'
import { ProtocolBadge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tooltip } from '@/components/ui/tooltip'
import { BarChart } from '@/components/charts/BarChart'
import { CategoryBarChart, type CategoryBarItem } from '@/components/charts/CategoryBarChart'
import { buildDailyBar } from './trafficHelpers'

export function TrafficUsersTab({
  params,
  inboundNameMap,
}: {
  params: TrafficQueryParams
  inboundNameMap: Map<number, string>
}) {
  const [expandedUserId, setExpandedUserId] = useState<number | null>(null)
  const usersDetailQ = useTrafficUsers(params, true)

  const usersBar = useMemo(
    () => buildDailyBar(usersDetailQ.data?.daily ?? []),
    [usersDetailQ.data?.daily],
  )
  const userCategoryItems = useMemo<CategoryBarItem[]>(
    () =>
      (usersDetailQ.data?.users ?? []).map((u) => ({
        key: String(u.user_id),
        label: u.user_name,
        up: u.up,
        down: u.down,
      })),
    [usersDetailQ.data?.users],
  )

  if (usersDetailQ.isLoading && !usersDetailQ.data) {
    return <Skeleton className="h-72 w-full" />
  }
  if (usersDetailQ.isError) {
    return (
      <ErrorState
        title="加载用户流量失败"
        message={usersDetailQ.error instanceof Error ? usersDetailQ.error.message : '请稍后重试'}
        onRetry={() => void usersDetailQ.refetch()}
      />
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="h-full">
          <CardHeader>
            <CardTitle>每日用户流量趋势</CardTitle>
          </CardHeader>
          <CardContent>
            <BarChart data={usersBar.data} unit={usersBar.unit} emptyText="所选区间暂无用户流量" />
          </CardContent>
        </Card>
        <Card className="h-full">
          <CardHeader>
            <CardTitle>按用户流量分布</CardTitle>
          </CardHeader>
          <CardContent>
            <CategoryBarChart
              items={userCategoryItems}
              ariaLabel="按用户流量分布"
              emptyText="所选区间暂无用户流量"
            />
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>按用户汇总（点击展开入站拆分）</CardTitle>
        </CardHeader>
        <div data-allow-h-scroll className="w-full overflow-x-auto">
          <Table className="min-w-[640px]">
            <TableHeader>
              <TableRow>
                <TableHead className="w-[34px] pr-0" />
                <TableHead>用户</TableHead>
                <TableHead>上行</TableHead>
                <TableHead>下行</TableHead>
                <TableHead>总计</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(usersDetailQ.data?.users ?? []).length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                    所选区间暂无用户流量记录
                  </TableCell>
                </TableRow>
              ) : (
                (usersDetailQ.data?.users ?? []).map((u) => {
                  const expanded = expandedUserId === u.user_id
                  return (
                    <Fragment key={u.user_id}>
                      <TableRow
                        className="cursor-pointer"
                        onClick={() => setExpandedUserId(expanded ? null : u.user_id)}
                      >
                        <TableCell className="pr-0">
                          {expanded ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                        </TableCell>
                        <TableCell className="font-semibold">
                          <Link
                            to="/users/$userId"
                            params={{ userId: String(u.user_id) }}
                            onClick={(e) => e.stopPropagation()}
                            className="text-foreground hover:text-primary-ink hover:underline"
                          >
                            {u.user_name}
                          </Link>
                        </TableCell>
                        <TableCell className="tabular-mono">↑ {fmtBytes(u.up)}</TableCell>
                        <TableCell className="tabular-mono">↓ {fmtBytes(u.down)}</TableCell>
                        <TableCell className="tabular-mono font-semibold">{fmtBytes(u.total)}</TableCell>
                      </TableRow>
                      {expanded && (
                        <TableRow className="bg-muted/25 hover:bg-muted/25">
                          <TableCell colSpan={5} className="p-3.5">
                            {(u.inbounds ?? []).length === 0 ? (
                              <span className="text-[12px] text-muted-foreground">无入站明细</span>
                            ) : (
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                                {(u.inbounds ?? []).map((ib) => (
                                  <div
                                    key={ib.inbound_id}
                                    className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]"
                                  >
                                    <div className="flex min-w-0 flex-col">
                                      <span
                                        className="truncate font-semibold"
                                        title={inboundNameMap.get(ib.inbound_id) || ib.inbound_tag}
                                      >
                                        {inboundNameMap.get(ib.inbound_id) || ib.inbound_tag}
                                      </span>
                                      <span className="text-[11px] text-muted-foreground">
                                        {ib.node_name} · {ib.protocol}
                                      </span>
                                    </div>
                                    <span className="tabular-mono font-semibold">{fmtBytes(ib.total)}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  )
                })
              )}
            </TableBody>
          </Table>
        </div>
      </Card>
    </div>
  )
}

export function TrafficInboundsTab({
  params,
  inboundNameMap,
}: {
  params: TrafficQueryParams
  inboundNameMap: Map<number, string>
}) {
  const [expandedInboundId, setExpandedInboundId] = useState<number | null>(null)
  const inboundsDetailQ = useTrafficInbounds(params, true)

  const inboundsBar = useMemo(
    () => buildDailyBar(inboundsDetailQ.data?.daily ?? []),
    [inboundsDetailQ.data?.daily],
  )
  const inboundCategoryItems = useMemo<CategoryBarItem[]>(
    () =>
      (inboundsDetailQ.data?.inbounds ?? []).map((ib) => ({
        key: String(ib.inbound_id),
        label: inboundNameMap.get(ib.inbound_id) || ib.inbound_tag,
        sublabel: ib.node_name || undefined,
        up: ib.up,
        down: ib.down,
      })),
    [inboundsDetailQ.data?.inbounds, inboundNameMap],
  )

  if (inboundsDetailQ.isLoading && !inboundsDetailQ.data) {
    return <Skeleton className="h-72 w-full" />
  }
  if (inboundsDetailQ.isError) {
    return (
      <ErrorState
        title="加载入站流量失败"
        message={inboundsDetailQ.error instanceof Error ? inboundsDetailQ.error.message : '请稍后重试'}
        onRetry={() => void inboundsDetailQ.refetch()}
      />
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="h-full">
          <CardHeader>
            <CardTitle>每日入站流量趋势</CardTitle>
          </CardHeader>
          <CardContent>
            <BarChart data={inboundsBar.data} unit={inboundsBar.unit} emptyText="所选区间暂无入站流量" />
          </CardContent>
        </Card>
        <Card className="h-full">
          <CardHeader>
            <CardTitle>按入站流量分布</CardTitle>
          </CardHeader>
          <CardContent>
            <CategoryBarChart
              items={inboundCategoryItems}
              ariaLabel="按入站流量分布"
              emptyText="所选区间暂无入站流量"
            />
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>按入站汇总（点击展开用户排行）</CardTitle>
        </CardHeader>
        <div data-allow-h-scroll className="w-full overflow-x-auto">
          <Table className="min-w-[640px]">
            <TableHeader>
              <TableRow>
                <TableHead className="w-[34px] pr-0" />
                <TableHead>入站</TableHead>
                <TableHead>协议</TableHead>
                <TableHead>所属服务器</TableHead>
                <TableHead>上行</TableHead>
                <TableHead>下行</TableHead>
                <TableHead>总计</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(inboundsDetailQ.data?.inbounds ?? []).length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="py-8 text-center text-muted-foreground">
                    所选区间暂无入站流量记录
                  </TableCell>
                </TableRow>
              ) : (
                (inboundsDetailQ.data?.inbounds ?? []).map((ib) => {
                  const expanded = expandedInboundId === ib.inbound_id
                  return (
                    <Fragment key={ib.inbound_id}>
                      <TableRow
                        className="cursor-pointer"
                        onClick={() => setExpandedInboundId(expanded ? null : ib.inbound_id)}
                      >
                        <TableCell className="pr-0">
                          {expanded ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                        </TableCell>
                        <TableCell>
                          <div
                            className="font-semibold"
                            title={inboundNameMap.get(ib.inbound_id) || ib.inbound_tag}
                          >
                            {inboundNameMap.get(ib.inbound_id) || ib.inbound_tag}
                            {ib.port > 0 ? (
                              <span className="tabular-mono ml-1 text-[12px] font-normal text-muted-foreground">
                                :{ib.port}
                              </span>
                            ) : null}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-1.5">
                            <ProtocolBadge protocol={ib.protocol} />
                            {ib.protocol.startsWith('snell') && (
                              <Tooltip content="Snell 限速由 nftables 实现，存在轻微误差；网速峰值为上报周期粒度">
                                <Info className="size-3.5 text-muted-foreground" />
                              </Tooltip>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>{ib.node_name}</TableCell>
                        <TableCell className="tabular-mono">↑ {fmtBytes(ib.up)}</TableCell>
                        <TableCell className="tabular-mono">↓ {fmtBytes(ib.down)}</TableCell>
                        <TableCell className="tabular-mono font-semibold">{fmtBytes(ib.total)}</TableCell>
                      </TableRow>
                      {expanded && (
                        <TableRow className="bg-muted/25 hover:bg-muted/25">
                          <TableCell colSpan={7} className="p-3.5">
                            {(ib.top_users ?? []).length === 0 ? (
                              <span className="text-[12px] text-muted-foreground">暂无用户排行</span>
                            ) : (
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                                {(ib.top_users ?? []).map((u) => (
                                  <div
                                    key={u.user_id}
                                    className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]"
                                  >
                                    <span className="font-medium">{u.user_name}</span>
                                    <span className="tabular-mono font-semibold">{fmtBytes(u.total)}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  )
                })
              )}
            </TableBody>
          </Table>
        </div>
      </Card>
    </div>
  )
}
