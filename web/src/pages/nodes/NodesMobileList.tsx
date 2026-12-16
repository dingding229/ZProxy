import { Link, useNavigate } from '@tanstack/react-router'
import { isNodeUpgradable, isUpgradeInProgress, type NodeItem } from '@/api/nodes'
import { formatPortGuardStateLabel } from '@/api/portGuard'
import { fmtPct } from '@/lib/format'
import { getNodeConnectionState } from '@/lib/nodeStatus'
import { countryCodeToFlag } from '@/lib/protocols'
import { Badge } from '@/components/ui/badge'
import { Checkbox } from '@/components/ui/checkbox'
import { UpgradeStateBadge } from '@/components/nodes/NodeUpgradeCard'
import { QuotaProgressBar } from '@/components/common/QuotaProgressBar'

export function NodesMobileList({
  filtered,
  selectedSet,
  toggleSelect,
}: {
  filtered: NodeItem[]
  selectedSet: Set<number>
  toggleSelect: (id: number) => void
}) {
  const navigate = useNavigate()

  return (
    <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
      {filtered.length === 0 ? (
        <div className="py-8 text-center text-[13px] text-muted-foreground">没有匹配的服务器</div>
      ) : null}
      {filtered.map((n) => {
        const upgrading = isUpgradeInProgress(n.upgrade_state)
        const showUpgradeState =
          upgrading || n.upgrade_state === 'failed' || n.upgrade_state === 'rolled_back'
        return (
          <div
            key={n.id}
            onClick={() => void navigate({ to: '/nodes/$nodeId', params: { nodeId: String(n.id) } })}
            className="flex cursor-pointer flex-col gap-2 rounded-[10px] border border-border bg-card p-3"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex min-w-0 flex-1 items-center gap-2">
                <span onClick={(e) => e.stopPropagation()} className="inline-flex shrink-0 items-center">
                  <Checkbox
                    ariaLabel={`选择服务器 ${n.name}`}
                    checked={selectedSet.has(n.id)}
                    onChange={() => toggleSelect(n.id)}
                  />
                </span>
                <strong className="truncate text-[13px]">
                  {countryCodeToFlag(n.effective_country_code)
                    ? `${countryCodeToFlag(n.effective_country_code)} ${n.name}`
                    : n.name}
                </strong>
              </div>
              {(() => {
                const connState = getNodeConnectionState(n)
                if (connState === 'online') {
                  return (
                    <Badge variant="success" className="shrink-0">
                      在线
                    </Badge>
                  )
                }
                if (connState === 'pending') {
                  return (
                    <Badge variant="warning" className="shrink-0" title="尚未安装 Agent">
                      等待接入
                    </Badge>
                  )
                }
                return (
                  <Badge variant="destructive" className="shrink-0">
                    离线
                  </Badge>
                )
              })()}
            </div>
            {getNodeConnectionState(n) === 'pending' && (
              <div className="flex items-center justify-between gap-2 text-[11.5px] text-muted-foreground">
                <span>尚未安装 Agent</span>
                <Link
                  to="/nodes/$nodeId"
                  params={{ nodeId: String(n.id) }}
                  search={{ tab: 'settings' }}
                  onClick={(e) => e.stopPropagation()}
                  className="text-primary-ink hover:underline"
                >
                  查看安装命令 →
                </Link>
              </div>
            )}
            <div className="tabular-mono flex flex-wrap items-center gap-1.5 text-[12px] text-muted-foreground">
              <span>
                {n.address} · {n.agent_version || '—'}
              </span>
              {isNodeUpgradable(n) && !upgrading ? (
                <Badge variant="info" className="px-1.5 py-0 text-[10.5px]">
                  有新版本
                </Badge>
              ) : null}
              {showUpgradeState ? <UpgradeStateBadge state={n.upgrade_state} /> : null}
              {n.port_guard_state &&
              n.port_guard_state !== 'off' &&
              n.port_guard_state !== 'off_local' ? (
                <Badge
                  variant={formatPortGuardStateLabel(n.port_guard_state).variant}
                  className="px-1.5 py-0 text-[10.5px]"
                >
                  端口{formatPortGuardStateLabel(n.port_guard_state).label}
                </Badge>
              ) : null}
            </div>
            <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
              <span>
                CPU {n.online && n.status ? fmtPct(n.status.cpu_pct) : '—'} · 连接{' '}
                {n.online && n.status ? n.status.proxy_conns : 0}
              </span>
              {n.applied_rev !== n.revision ? (
                <Badge variant="warning" className="px-1.5 py-0 text-[10.5px]">
                  同步中
                </Badge>
              ) : null}
            </div>
            {(n.quota?.quota_bytes ?? n.quota_bytes ?? 0) > 0 && (
              <QuotaProgressBar
                compact
                usedBytes={n.quota?.used_bytes ?? 0}
                quotaBytes={n.quota?.quota_bytes ?? n.quota_bytes ?? 0}
                exceeded={n.quota?.exceeded ?? Boolean(n.quota_exceeded)}
                willExceedBeforeReset={n.quota?.will_exceed_before_reset}
                estimatedExhaustedAt={n.quota?.estimated_exhausted_at}
              />
            )}
          </div>
        )
      })}
    </div>
  )
}
