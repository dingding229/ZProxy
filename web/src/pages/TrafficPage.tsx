import { useEffect, useMemo, useState } from 'react'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { useAllInbounds } from '@/api/inbounds'
import type { TrafficQueryParams } from '@/api/traffic'
import { getInboundDisplayName } from '@/lib/protocols'
import { Card, CardContent } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { Tabs } from '@/components/ui/tabs'
import { DateRangePicker, type DateRangeValue } from '@/components/common/DateRangePicker'
import {
  dateRangeToQueryParams,
  defaultDateRange,
  resolveDateRangeTimestamps,
} from '@/components/common/dateRange'
import { AccessStatsPanel } from '@/components/access/AccessStatsPanel'
import { TrafficServersTab } from './traffic/TrafficServersTab'
import { TrafficInboundsTab, TrafficUsersTab } from './traffic/TrafficUsersInboundsTabs'
import {
  TrafficForwardsTab,
  TrafficIpsTab,
  TrafficPeaksTab,
  TrafficUnattributedTab,
} from './traffic/TrafficExtraTabs'
import { useUrlParam } from '@/lib/useUrlParams'

type TrafficTabKey =
  | 'servers'
  | 'users'
  | 'inbounds'
  | 'ips'
  | 'peaks'
  | 'forwards'
  | 'unattributed'
  | 'access_stats'

export function TrafficPage() {
  const [tab, setTab] = useUrlParam<TrafficTabKey>('tab', 'servers', [
    'servers',
    'users',
    'inbounds',
    'ips',
    'peaks',
    'forwards',
    'unattributed',
    'access_stats',
  ] as const)
  const [dateRange, setDateRange] = useState<DateRangeValue>(() => defaultDateRange('this_month'))
  const [filterNode, setFilterNode] = useUrlParam('node', '0')
  const [filterUser, setFilterUser] = useUrlParam('user', '0')

  const nodesQ = useNodes()
  const usersQ = useUsers()
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const users = useMemo(() => usersQ.data?.users ?? [], [usersQ.data?.users])

  useEffect(() => {
    if (filterNode === '0' || !nodesQ.data) return
    const nid = Number(filterNode)
    if (!Number.isInteger(nid) || !nodes.some((n) => n.id === nid)) {
      setFilterNode('0')
    }
  }, [filterNode, nodes, nodesQ.data, setFilterNode])

  useEffect(() => {
    if (filterUser === '0' || !usersQ.data) return
    const uid = Number(filterUser)
    if (!Number.isInteger(uid) || !users.some((u) => u.id === uid)) {
      setFilterUser('0')
    }
  }, [filterUser, users, usersQ.data, setFilterUser])

  const nodeMap = useMemo(() => {
    const m = new Map<number, (typeof nodes)[number]>()
    for (const n of nodes) m.set(n.id, n)
    return m
  }, [nodes])

  const baseParams: TrafficQueryParams = useMemo(() => {
    const r = dateRangeToQueryParams(dateRange)
    const nid = Number(filterNode) || 0
    const uid = Number(filterUser) || 0
    return {
      ...r,
      ...(nid > 0 ? { node_id: nid } : {}),
      ...(uid > 0 ? { user_id: uid } : {}),
    }
  }, [dateRange, filterNode, filterUser])

  const accessStatsParams = useMemo(() => {
    const resolved = resolveDateRangeTimestamps(dateRange)
    return {
      user_id: baseParams.user_id,
      node_id: baseParams.node_id,
      from: resolved.from,
      to: resolved.to,
    }
  }, [dateRange, baseParams.user_id, baseParams.node_id])

  const allInboundsQ = useAllInbounds(
    {},
    { enabled: tab === 'inbounds' || tab === 'users' || tab === 'peaks' },
  )
  const inboundNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const ib of allInboundsQ.data?.inbounds ?? []) {
      m.set(ib.id, getInboundDisplayName(ib))
    }
    return m
  }, [allInboundsQ.data?.inbounds])

  const nodeOptions = useMemo(
    () => [
      { value: '0', label: '全部服务器' },
      ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
    ],
    [nodes],
  )

  const userOptions = useMemo(
    () => [
      { value: '0', label: '全部用户' },
      ...users.map((u) => ({ value: String(u.id), label: u.name })),
    ],
    [users],
  )

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">流量明细</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          按服务器、用户、入站、连接 IP、网速峰值、转发与未归属维度分析流量构成与趋势
        </p>
      </div>

      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
          <DateRangePicker value={dateRange} onChange={setDateRange} />
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={filterNode}
              onChange={setFilterNode}
              options={nodeOptions}
              className="min-w-[140px]"
              ariaLabel="按服务器筛选"
            />
            <Select
              value={filterUser}
              onChange={setFilterUser}
              options={userOptions}
              className="min-w-[140px]"
              ariaLabel="按用户筛选"
            />
          </div>
        </CardContent>
      </Card>

      <Tabs
        value={tab}
        onChange={setTab}
        items={[
          { value: 'servers', label: '按服务器' },
          { value: 'users', label: '按用户' },
          { value: 'inbounds', label: '按入站' },
          { value: 'ips', label: '连接 IP' },
          { value: 'peaks', label: '网速峰值' },
          { value: 'forwards', label: '转发' },
          { value: 'unattributed', label: '未归属' },
          { value: 'access_stats', label: '访问统计' },
        ]}
      />

      {tab === 'servers' && (
        <TrafficServersTab params={baseParams} nodeMap={nodeMap} nodesLoaded={nodesQ.data !== undefined} />
      )}
      {tab === 'users' && <TrafficUsersTab params={baseParams} inboundNameMap={inboundNameMap} />}
      {tab === 'inbounds' && (
        <TrafficInboundsTab params={baseParams} inboundNameMap={inboundNameMap} />
      )}
      {tab === 'ips' && (
        <TrafficIpsTab
          key={`${baseParams.range ?? ''}-${baseParams.from ?? ''}-${baseParams.to ?? ''}-${filterNode}-${filterUser}`}
          params={baseParams}
        />
      )}
      {tab === 'peaks' && <TrafficPeaksTab params={baseParams} inboundNameMap={inboundNameMap} />}
      {tab === 'forwards' && <TrafficForwardsTab params={baseParams} />}
      {tab === 'unattributed' && <TrafficUnattributedTab params={baseParams} />}
      {tab === 'access_stats' && <AccessStatsPanel params={accessStatsParams} showRefresh />}
    </div>
  )
}
