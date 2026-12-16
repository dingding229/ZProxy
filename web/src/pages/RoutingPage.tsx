import { Suspense, lazy, useMemo } from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { useGeoData, useOutbounds, useRouteSets } from '@/api/routing'
import { useNodes } from '@/api/nodes'
import { KpiCard } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs } from '@/components/ui/tabs'
import { OutboundsTab } from '@/components/routing/OutboundsTab'

const RouteSetsTab = lazy(() =>
  import('@/components/routing/RouteSetsTab').then((m) => ({ default: m.RouteSetsTab })),
)
const GeoDataTab = lazy(() =>
  import('@/components/routing/GeoDataTab').then((m) => ({ default: m.GeoDataTab })),
)
const ConfigHistoryPanel = lazy(() =>
  import('@/components/history/ConfigHistoryPanel').then((m) => ({
    default: m.ConfigHistoryPanel,
  })),
)

type RoutingTabKey = 'outbounds' | 'route-sets' | 'geodata' | 'history'

export function RoutingPage() {
  const navigate = useNavigate()
  const search = useSearch({ from: '/app/routing' })
  const tab: RoutingTabKey = search.tab ?? 'outbounds'
  const setTab = (next: RoutingTabKey) => {
    void navigate({
      to: '/routing',
      search: next === 'outbounds' ? {} : { tab: next },
      replace: true,
    })
  }
  const { data: outbounds = [] } = useOutbounds()
  const { data: routeSets = [] } = useRouteSets()
  const { data: nodes = [] } = useNodes()
  const { data: geo } = useGeoData()

  const boundNodeCount = useMemo(
    () => nodes.filter((n) => Boolean(n.route_set_id)).length,
    [nodes],
  )
  const totalRules = useMemo(
    () => routeSets.reduce((sum, rs) => sum + (rs.rules?.length ?? 0), 0),
    [routeSets],
  )
  const geoReadyCount = (geo?.files ?? []).length

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">出站与分流</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          管理多协议出站（WARP / WireGuard / SOCKS5 / HTTP / 服务器链式）、路由分流方案与 GeoData 数据源
        </p>
      </div>

      <div className="grid grid-cols-2 gap-2.5 md:gap-4 lg:grid-cols-4">
        <KpiCard
          label="自定义出站"
          value={outbounds.length}
          meta="另含 direct / block 内置出站"
        />
        <KpiCard
          label="路由方案"
          value={routeSets.length}
          meta={`共 ${totalRules} 条分流规则`}
        />
        <KpiCard
          label="已绑定服务器"
          value={`${boundNodeCount} / ${nodes.length}`}
          meta="在服务器详情页绑定方案"
        />
        <KpiCard
          label="GeoData 数据"
          value={`${geoReadyCount} / 2`}
          meta={geo?.settings?.auto_update ? '已开启自动更新' : '手动更新模式'}
        />
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        items={[
          { value: 'outbounds', label: '出站管理', badge: outbounds.length },
          { value: 'route-sets', label: '路由方案', badge: routeSets.length },
          { value: 'geodata', label: 'GeoData 与设置' },
          { value: 'history', label: '变更历史' },
        ]}
      />

      {tab === 'outbounds' && <OutboundsTab />}
      {tab === 'route-sets' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <RouteSetsTab />
        </Suspense>
      )}
      {tab === 'geodata' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <GeoDataTab />
        </Suspense>
      )}
      {tab === 'history' && (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <ConfigHistoryPanel compact />
        </Suspense>
      )}
    </div>
  )
}
