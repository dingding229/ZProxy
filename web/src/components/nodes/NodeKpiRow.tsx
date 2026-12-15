import type { Heartbeat, NodeItem } from '@/api/nodes'
import { calcPct, fmtBytes, fmtPct, fmtRate } from '@/lib/format'
import { getNodeConnectionState } from '@/lib/nodeStatus'
import { Badge } from '@/components/ui/badge'
import { KpiCard } from '@/components/ui/card'

export function NodeKpiRow({
  node,
  hb,
  onOpenQuota,
}: {
  node: NodeItem
  hb: Heartbeat | null | undefined
  onOpenQuota: () => void
}) {
  const connState = getNodeConnectionState(node)
  const memPct = hb ? calcPct(hb.mem_used, hb.mem_total) : null
  const quotaUsed = node.quota?.used_bytes ?? 0
  const quotaLimit = node.quota?.quota_bytes ?? node.quota_bytes ?? 0

  return (
    <div className="grid grid-cols-2 gap-2.5 md:gap-4 lg:grid-cols-4">
      <KpiCard
        label="实时速率"
        value={
          node.online && hb
            ? `↓ ${fmtRate(hb.net_tx_bps)}`
            : connState === 'pending'
              ? '等待接入'
              : '离线'
        }
        meta={
          node.online && hb ? (
            <span className="tabular-mono">
              ↑ {fmtRate(hb.net_rx_bps)} · {hb.proxy_conns} 连接
            </span>
          ) : connState === 'pending' ? (
            <span>尚未安装 Agent</span>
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
      <div
        role="button"
        tabIndex={0}
        onClick={onOpenQuota}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault()
            onOpenQuota()
          }
        }}
        className="cursor-pointer rounded-[10px] transition-opacity hover:opacity-90"
        title="点击查看或修改流量额度设置"
      >
        <KpiCard
          label="本周期流量"
          badge={node.quota?.exceeded ? <Badge variant="destructive">已超额</Badge> : undefined}
          value={fmtBytes(quotaUsed)}
          meta={
            <span className="tabular-mono">
              {quotaLimit > 0 ? `上限 ${fmtBytes(quotaLimit)}` : '不限量 · 点击配置'}
            </span>
          }
        />
      </div>
    </div>
  )
}
