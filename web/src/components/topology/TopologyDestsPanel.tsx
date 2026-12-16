import { X } from 'lucide-react'
import type { TopologyDestinationsResponse } from '@/api/topology'
import { fmtBpsFull, fmtBpsShort } from '@/lib/topology/graph'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'

interface TopologyDestsPanelProps {
  data: TopologyDestinationsResponse | undefined
  isLoading: boolean
  error: string | null
  onClose: () => void
  maxHeightPx: number
}

export function TopologyDestsPanel({
  data,
  isLoading,
  error,
  onClose,
  maxHeightPx,
}: TopologyDestsPanelProps) {
  const items = data?.items ?? []
  const totalBps =
    items.some((i) => i.bps != null) || data?.other.bps != null
      ? items.reduce((a, i) => a + (i.bps ?? 0), 0) + (data?.other.bps ?? 0)
      : null

  return (
    <aside
      aria-label="目的服务列表"
      data-testid="topology-dests-panel"
      style={{ maxHeight: `${maxHeightPx}px` }}
      className="flex w-[260px] shrink-0 flex-col border-l border-border bg-card"
    >
      <div className="flex items-start justify-between gap-2 border-b border-border px-3 py-2.5">
        <div className="min-w-0">
          <div className="text-[14px] font-semibold text-foreground">目的服务</div>
          <div className="tabular-mono mt-0.5 text-[11.5px] text-muted-foreground">
            全网出站 · {fmtBpsFull(totalBps)}
          </div>
        </div>
        <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="关闭目的服务">
          <X className="size-4" />
        </Button>
      </div>

      <div className="flex flex-1 flex-col overflow-y-auto">
        {isLoading && !data ? (
          <div className="flex flex-col gap-2 p-2.5">
            {[0, 1, 2, 3, 4].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : error && !data ? (
          <div className="px-3 py-5 text-center text-[12px] text-destructive">
            加载目的服务失败：{error}
          </div>
        ) : items.length === 0 ? (
          <div className="px-3 py-6 text-center text-[12px] text-muted-foreground">
            当前没有活跃出站目标
          </div>
        ) : (
          <>
            {items.map((item) => (
              <div
                key={item.host}
                className="flex flex-col gap-0.5 border-b border-border px-3 py-2 last:border-b-0"
              >
                <div className="flex items-center justify-between gap-2 text-[12.5px] leading-snug">
                  <strong className="truncate font-semibold text-foreground" title={item.host}>
                    {item.host}
                  </strong>
                  <span className="tabular-mono shrink-0 font-semibold text-foreground">
                    {fmtBpsShort(item.bps)}
                  </span>
                </div>
                <div className="tabular-mono flex items-center justify-between text-[11.5px] text-muted-foreground">
                  <span>{item.connections.toLocaleString('en-US')} 连接</span>
                  <span>{item.landing_server_ids.length} 台落地</span>
                </div>
              </div>
            ))}
            {data && data.other.connections > 0 && (
              <div className="flex flex-col gap-0.5 border-t border-border bg-muted px-3 py-2">
                <div className="flex items-center justify-between text-[12px] font-medium text-foreground-secondary">
                  <span>其他目标</span>
                  <span className="tabular-mono">{fmtBpsShort(data.other.bps)}</span>
                </div>
                <div className="tabular-mono text-[11.5px] text-muted-foreground">
                  {data.other.connections.toLocaleString('en-US')} 连接
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </aside>
  )
}
