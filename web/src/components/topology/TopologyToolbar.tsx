import type { CompositionEventHandler } from 'react'
import { Search } from 'lucide-react'
import type { TopologyLinkKind, TopologyLinkStatus, TopologyPath } from '@/api/topology'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, type SelectOption } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'

interface TopologyToolbarProps {
  search: string
  onSearchChange: (v: string) => void
  searchImeProps?: {
    onCompositionStart: CompositionEventHandler<HTMLInputElement>
    onCompositionEnd: CompositionEventHandler<HTMLInputElement>
  }
  onlyAbnormal: boolean
  onToggleAbnormal: () => void
  status: 'all' | TopologyLinkStatus
  onStatusChange: (v: 'all' | TopologyLinkStatus) => void
  kind: 'all' | TopologyLinkKind
  onKindChange: (v: 'all' | TopologyLinkKind) => void
  traceSubNodeId: number | null
  onTraceChange: (id: number | null) => void
  paths: TopologyPath[]
  hasFilter: boolean
  onClearFilters: () => void
  view: 'graph' | 'table'
  onViewChange: (v: 'graph' | 'table') => void
}

const STATUS_OPTIONS: SelectOption[] = [
  { value: 'all', label: '全部状态' },
  { value: 'down', label: '故障' },
  { value: 'degraded', label: '质量下降' },
  { value: 'ok', label: '正常' },
  { value: 'unknown', label: '未检测' },
  { value: 'disabled', label: '已停用' },
]

const KIND_OPTIONS: SelectOption[] = [
  { value: 'all', label: '全部类型' },
  { value: 'relay', label: '入站中转' },
  { value: 'forward', label: '端口转发' },
  { value: 'chain_outbound', label: '链式出站' },
  { value: 'ext_entry', label: '外部入口' },
]

export function TopologyToolbar({
  search,
  onSearchChange,
  searchImeProps,
  onlyAbnormal,
  onToggleAbnormal,
  status,
  onStatusChange,
  kind,
  onKindChange,
  traceSubNodeId,
  onTraceChange,
  paths,
  hasFilter,
  onClearFilters,
  view,
  onViewChange,
}: TopologyToolbarProps) {
  const traceOptions: SelectOption[] = [
    { value: '', label: '路径追踪：全部' },
    ...paths.map((p) => ({
      value: String(p.sub_node_id),
      label: p.name,
    })),
  ]

  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-[240px]">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
          <Input
            type="search"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            onCompositionStart={searchImeProps?.onCompositionStart}
            onCompositionEnd={searchImeProps?.onCompositionEnd}
            placeholder="搜索服务器、IP、端口…"
            aria-label="搜索拓扑"
            className="h-8 pl-8 text-[13px]"
          />
        </div>

        <Button
          variant={onlyAbnormal ? 'secondary' : 'outline'}
          size="sm"
          onClick={onToggleAbnormal}
          className={
            onlyAbnormal
              ? 'border-primary-border bg-primary-soft text-primary-ink hover:bg-primary-soft'
              : undefined
          }
        >
          只看异常
        </Button>

        <Select
          value={status}
          onChange={(v) => onStatusChange(v as 'all' | TopologyLinkStatus)}
          options={STATUS_OPTIONS}
          ariaLabel="按链路状态筛选"
          className="h-8 w-[136px] text-[12.5px]"
        />

        <Select
          value={kind}
          onChange={(v) => onKindChange(v as 'all' | TopologyLinkKind)}
          options={KIND_OPTIONS}
          ariaLabel="按链路类型筛选"
          className="h-8 w-[124px] text-[12.5px]"
        />

        <Select
          value={traceSubNodeId != null ? String(traceSubNodeId) : ''}
          onChange={(v) => onTraceChange(v ? Number(v) : null)}
          options={traceOptions}
          ariaLabel="按订阅节点路径追踪"
          searchable={paths.length > 8}
          searchPlaceholder="搜索订阅节点…"
          className="h-8 w-full sm:w-[210px] text-[12.5px]"
        />

        {hasFilter && (
          <Button variant="ghost" size="sm" onClick={onClearFilters}>
            清除筛选
          </Button>
        )}
      </div>

      <div className="hidden md:block">
        <SegmentedControl
          value={view}
          onChange={onViewChange}
          items={[
            { value: 'graph', label: '拓扑图' },
            { value: 'table', label: '链路表' },
          ]}
        />
      </div>
    </div>
  )
}
