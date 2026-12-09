import { Link } from '@tanstack/react-router'
import type { Forward, TargetHealth } from '@/api/types'
import {
  formatForwardBalance,
  formatForwardListen,
  formatForwardNetwork,
  formatForwardTargetChain,
  getForwardHopCount,
  getForwardLandingInboundId,
  FORWARD_HEALTH_ERROR_ZH,
} from '@/lib/relays'
import { Badge, StatusDot } from '@/components/ui/badge'

export function ForwardStatusBadge({ forward }: { forward: Forward }) {
  if (forward.status === 'landing_disabled') {
    return (
      <Badge variant="warning">
        <StatusDot variant="warning" />
        落地已停用
      </Badge>
    )
  }
  if (!forward.enabled) {
    return (
      <Badge>
        <StatusDot variant="muted" />
        已停用
      </Badge>
    )
  }
  if (forward.status === 'offline') {
    return (
      <Badge variant="warning">
        <StatusDot variant="warning" />
        节点离线
      </Badge>
    )
  }
  if (forward.status === 'error') {
    return (
      <span className="group relative inline-flex">
        <Badge variant="destructive" title={forward.error || '应用配置失败'}>
          <StatusDot variant="destructive" />
          错误
        </Badge>
        {forward.error && (
          <div className="pointer-events-none absolute right-0 top-[calc(100%+6px)] z-40 hidden w-max max-w-[280px] rounded-[8px] bg-foreground px-2.5 py-2 text-[12px] leading-snug text-background shadow-lg group-hover:block whitespace-normal">
            {forward.error}
          </div>
        )}
      </span>
    )
  }
  return (
    <Badge variant="success">
      <StatusDot variant="success" />
      正常
    </Badge>
  )
}

export function ForwardListenCell({
  listen,
  port,
  portEnd,
  network,
  hideNetwork = false,
}: {
  listen: string
  port: number
  portEnd?: number | null
  network: string
  hideNetwork?: boolean
}) {
  const netLabel = formatForwardNetwork(network)
  return (
    <div>
      <div className="tabular-mono font-semibold">{formatForwardListen(listen, port, portEnd)}</div>
      {!hideNetwork && (
        <div className="mt-0.5">
          <Badge variant={netLabel === 'TCP+UDP' ? 'info' : 'default'} className="px-1.5 py-0 text-[10px]">
            {netLabel}
          </Badge>
        </div>
      )}
    </div>
  )
}

function HealthDot({
  enabled,
  healthCheck,
  h,
}: {
  enabled: boolean
  healthCheck: boolean
  h?: TargetHealth
}) {
  if (!enabled || !healthCheck || !h) {
    return <StatusDot variant="muted" />
  }
  return h.ok ? <StatusDot variant="success" /> : <StatusDot variant="destructive" />
}

export function RelayTargetLink({ forward }: { forward: Forward }) {
  const chainText = formatForwardTargetChain(forward)
  const fullChainTitle = formatForwardTargetChain(forward, { includePorts: true })
  const landingInboundId = getForwardLandingInboundId(forward)
  const hopCount = getForwardHopCount(forward)
  if (chainText === '—' && !forward.relay_inbound && !forward.relay_forward_id) {
    return <span className="text-muted-foreground">—</span>
  }
  const h = forward.health[0]

  return (
    <div className="min-w-0">
      <div className="flex min-w-0 items-center gap-1.5">
        <HealthDot
          enabled={forward.enabled && forward.status !== 'landing_disabled' && forward.status !== 'offline'}
          healthCheck={forward.health_check}
          h={h}
        />
        {landingInboundId ? (
          <Link
            to="/inbounds/$inboundId"
            params={{ inboundId: String(landingInboundId) }}
            className="min-w-0 truncate font-medium text-primary-ink hover:underline"
            title={`→ ${fullChainTitle}`}
          >
            → {chainText}
          </Link>
        ) : forward.relay_forward_id ? (
          <Link
            to="/forwards/$forwardId"
            params={{ forwardId: String(forward.relay_forward_id) }}
            className="min-w-0 truncate font-medium text-primary-ink hover:underline"
            title={`→ ${fullChainTitle}`}
          >
            → {chainText}
          </Link>
        ) : (
          <span className="min-w-0 truncate font-medium text-foreground" title={`→ ${fullChainTitle}`}>
            → {chainText}
          </span>
        )}
      </div>
      <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
        {hopCount > 1 ? `${hopCount} 跳链路 · 跟随上游同步` : '目标锁定 · 跟随入站同步'}
      </div>
    </div>
  )
}

export function ForwardTargetsCell({ forward }: { forward: Forward }) {
  if (forward.kind === 'relay' && (forward.relay_inbound || forward.relay_forward_id || (forward.chain?.hops?.length ?? 0) > 0)) {
    return <RelayTargetLink forward={forward} />
  }
  const first = forward.targets[0]
  if (!first) return <span className="text-muted-foreground">—</span>

  const hMap = new Map(forward.health.map((h) => [h.addr, h]))
  const extra = forward.targets.length - 1
  const subText =
    forward.targets.length > 1
      ? `${formatForwardBalance(forward.balance, forward.targets.length)} · ${forward.targets.length} 个目标`
      : '单目标'

  return (
    <div>
      <div className="inline-flex items-center gap-1.5">
        <HealthDot enabled={forward.enabled} healthCheck={forward.health_check} h={hMap.get(first.addr)} />
        <span
          className="tabular-mono inline-block max-w-[160px] truncate text-[12px]"
          title={first.addr}
        >
          {first.addr}
        </span>
        {extra > 0 && (
          <span
            tabIndex={0}
            className="group relative inline-flex cursor-default items-center rounded-full border border-border bg-muted px-1.5 py-0 text-[11px] font-medium text-foreground-secondary"
          >
            +{extra}
            <div className="pointer-events-none absolute left-0 top-[calc(100%+6px)] z-40 hidden min-w-[230px] rounded-[8px] bg-foreground p-2 text-[11px] text-background shadow-lg group-hover:block group-focus:block">
              <div className="flex flex-col gap-1">
                {forward.targets.map((t, idx) => {
                  const h = hMap.get(t.addr)
                  const st = !forward.health_check
                    ? '未探测'
                    : !h
                      ? '等待'
                      : h.ok
                        ? `${h.latency_ms}ms`
                        : FORWARD_HEALTH_ERROR_ZH[h.error] || h.error || '异常'
                  const wTxt = forward.balance === 'failover' ? '' : `w=${t.weight || 1} · `
                  return (
                    <div key={`${t.addr}-${idx}`} className="flex items-center justify-between gap-3">
                      <span className="inline-flex items-center gap-1.5">
                        <HealthDot enabled={forward.enabled} healthCheck={forward.health_check} h={h} />
                        <span className="tabular-mono">
                          #{idx + 1} {t.addr}
                        </span>
                      </span>
                      <span className="tabular-mono opacity-85">
                        {wTxt}
                        {st}
                      </span>
                    </div>
                  )
                })}
              </div>
            </div>
          </span>
        )}
      </div>
      <div className="mt-0.5 text-[11px] text-muted-foreground">{subText}</div>
    </div>
  )
}
