import { Fragment, type ReactNode } from 'react'
import { Link } from '@tanstack/react-router'
import type { Forward, TargetHealth } from '@/api/types'
import { fmtTime } from '@/lib/format'
import {
  formatForwardListen,
  formatForwardNetwork,
  formatForwardTargetChain,
  getForwardHopCount,
  getForwardLandingInboundId,
  getForwardTargetChainSegments,
  getLatencyToneClass,
  summarizeForwardLatency,
  summarizeForwardOwnLatency,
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
  publicPort,
  network,
  hideNetwork = false,
}: {
  listen: string
  port: number
  portEnd?: number | null
  publicPort?: number | null
  network: string
  hideNetwork?: boolean
}) {
  const netLabel = formatForwardNetwork(network)
  return (
    <div className="min-w-0">
      <div className="tabular-mono text-[12px] font-semibold leading-snug whitespace-normal break-words">
        {formatForwardListen(listen, port, portEnd, publicPort)}
      </div>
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

export function RelayTargetLink({
  forward,
  forwardMap,
}: {
  forward: Forward
  forwardMap?: Map<number, Forward>
}) {
  const segments = getForwardTargetChainSegments(forward)
  const fullChainTitle = formatForwardTargetChain(forward, { includePorts: true })
  const landingInboundId = getForwardLandingInboundId(forward)
  const hopCount = getForwardHopCount(forward)
  if (segments.length === 0 && !forward.relay_inbound && !forward.relay_forward_id) {
    return <span className="text-muted-foreground">—</span>
  }
  const h = forward.health[0]
  const showPerHopLatency = hopCount > 1 && segments.length > 1

  const chainContent = (
    <span className="inline-flex flex-wrap items-center gap-x-1 gap-y-0.5 leading-snug whitespace-normal">
      {segments.map((seg, idx) => {
        let hopLatencyNode: ReactNode = null
        if (showPerHopLatency) {
          const probeFwd =
            seg.probeForwardId === forward.id
              ? forward
              : seg.probeForwardId
                ? forwardMap?.get(seg.probeForwardId)
                : undefined
          if (probeFwd && probeFwd.health_check) {
            const hopSum = summarizeForwardOwnLatency(probeFwd)
            if (hopSum.kind === 'ok' && hopSum.minMs !== undefined) {
              hopLatencyNode = (
                <span
                  className={`tabular-mono text-[11px] font-medium ${getLatencyToneClass(hopSum.minMs)}`}
                >
                  ({hopSum.minMs}ms)
                </span>
              )
            } else if (hopSum.kind === 'error') {
              hopLatencyNode = (
                <span className="text-[11px] font-medium text-destructive">(异常)</span>
              )
            }
          }
        }
        if (seg.isLanding) {
          return (
            <Fragment key={`${idx}-${seg.text}`}>
              {idx > 0 ? ' ' : null}
              <span className="inline min-w-0 break-words">
                <span className="mr-1 text-muted-foreground" aria-hidden="true">
                  →
                </span>
                {' '}
                <span className="font-semibold">{seg.text}</span>
                {hopLatencyNode ? (
                  <>
                    {' '}
                    <span className="ml-1 inline-flex whitespace-nowrap">{hopLatencyNode}</span>
                  </>
                ) : null}
              </span>
            </Fragment>
          )
        }
        return (
          <Fragment key={`${idx}-${seg.text}`}>
            {idx > 0 ? ' ' : null}
            <span className="inline-flex items-center gap-x-1 whitespace-nowrap">
              <span className="text-muted-foreground" aria-hidden="true">
                →
              </span>
              {' '}
              <span>{seg.text}</span>
              {hopLatencyNode ? (
                <>
                  {' '}
                  <span className="inline-flex shrink-0">{hopLatencyNode}</span>
                </>
              ) : null}
            </span>
          </Fragment>
        )
      })}
    </span>
  )

  return (
    <div className="min-w-0 whitespace-normal">
      <div className="flex min-w-0 items-start gap-1.5">
        <span className="mt-[5px] inline-flex shrink-0">
          <HealthDot
            enabled={forward.enabled && forward.status !== 'landing_disabled' && forward.status !== 'offline'}
            healthCheck={forward.health_check}
            h={h}
          />
        </span>
        {landingInboundId ? (
          <Link
            to="/inbounds/$inboundId"
            params={{ inboundId: String(landingInboundId) }}
            data-forward-target-chain=""
            className="min-w-0 font-medium text-primary-ink hover:underline"
            title={`→ ${fullChainTitle}`}
          >
            {chainContent}
          </Link>
        ) : forward.relay_forward_id ? (
          <Link
            to="/forwards/$forwardId"
            params={{ forwardId: String(forward.relay_forward_id) }}
            data-forward-target-chain=""
            className="min-w-0 font-medium text-primary-ink hover:underline"
            title={`→ ${fullChainTitle}`}
          >
            {chainContent}
          </Link>
        ) : (
          <span
            data-forward-target-chain=""
            className="min-w-0 font-medium text-foreground"
            title={`→ ${fullChainTitle}`}
          >
            {chainContent}
          </span>
        )}
      </div>
      <div className="mt-0.5 text-[11px] text-muted-foreground">
        {hopCount > 1 ? `${hopCount} 跳链路 · 跟随上游同步` : '目标锁定 · 跟随入站同步'}
      </div>
    </div>
  )
}

export function ForwardLatencyCell({
  forward,
  forwardMap,
  onEnableHealthCheck,
}: {
  forward: Forward
  forwardMap?: Map<number, Forward>
  onEnableHealthCheck?: (f: Forward) => void
}) {
  const summary = summarizeForwardLatency(forward, forwardMap)

  // 未开启健康检查
  if (summary.kind === 'disabled') {
    const canEnable = Boolean(onEnableHealthCheck)
    return (
      <span className="group relative inline-flex items-center">
        {canEnable ? (
          <button
            type="button"
            onClick={() => onEnableHealthCheck?.(forward)}
            className="tabular-mono inline-flex cursor-pointer items-center rounded px-1 py-0.5 text-[12px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            aria-label="开启健康检查后显示延迟"
          >
            —
          </button>
        ) : (
          <span className="tabular-mono text-[12px] text-muted-foreground">—</span>
        )}
        <div className="pointer-events-none absolute right-0 top-[calc(100%+6px)] z-40 hidden w-max max-w-[240px] rounded-[8px] bg-foreground px-2.5 py-2 text-[11.5px] leading-snug text-background shadow-lg group-hover:block group-focus-within:block whitespace-normal">
          <div>开启健康检查后显示延迟</div>
          {canEnable && <div className="mt-0.5 opacity-75">点击「—」一键开启</div>}
        </div>
      </span>
    )
  }

  // 多跳部分未探测
  if (summary.kind === 'partial_disabled') {
    const canEnableSelf = !forward.health_check && Boolean(onEnableHealthCheck)
    return (
      <span className="group relative inline-flex items-center">
        {canEnableSelf ? (
          <button
            type="button"
            onClick={() => onEnableHealthCheck?.(forward)}
            className="cursor-pointer rounded px-1 py-0.5 text-[12px] text-muted-foreground underline decoration-dotted underline-offset-2 hover:bg-muted hover:text-foreground"
          >
            部分未探测
          </button>
        ) : (
          <span className="text-[12px] text-muted-foreground">部分未探测</span>
        )}
        <div className="pointer-events-none absolute right-0 top-[calc(100%+6px)] z-40 hidden min-w-[230px] max-w-[300px] rounded-[8px] bg-foreground p-2.5 text-[11.5px] leading-snug text-background shadow-lg group-hover:block group-focus-within:block whitespace-normal">
          <div className="mb-1 font-medium opacity-85">链路各跳探测状态</div>
          <div className="flex flex-col gap-1">
            {summary.hops.map((hop, idx) => {
              const s = hop.summary
              const val = !s || s.kind === 'disabled'
                ? '未开启'
                : s.kind === 'pending'
                  ? '等待探测'
                  : s.kind === 'ok'
                    ? `${s.minMs ?? 0}ms`
                    : s.errorText || '异常'
              return (
                <div key={`${hop.forwardId}-${idx}`} className="flex items-center justify-between gap-3">
                  <span className="truncate">{hop.label}</span>
                  <span className="tabular-mono shrink-0 opacity-90">{val}</span>
                </div>
              )
            })}
          </div>
          {canEnableSelf && <div className="mt-1.5 border-t border-background/15 pt-1 opacity-75">点击开启本跳健康检查</div>}
        </div>
      </span>
    )
  }

  // 等待首次探测
  if (summary.kind === 'pending') {
    return <span className="tabular-mono text-[12px] text-muted-foreground">等待探测</span>
  }

  const probeTimeLabel = summary.checkedAt > 0 ? fmtTime(summary.checkedAt, 'relative') : ''

  // 探测失败
  if (summary.kind === 'error') {
    return (
      <span tabIndex={0} className="group relative inline-flex cursor-default items-center">
        <span className="text-[12px] font-medium text-destructive">{summary.errorText || '异常'}</span>
        <div className="pointer-events-none absolute right-0 top-[calc(100%+6px)] z-40 hidden min-w-[220px] max-w-[300px] rounded-[8px] bg-foreground p-2.5 text-[11.5px] leading-snug text-background shadow-lg group-hover:block group-focus-within:block whitespace-normal">
          {summary.isMultiHop ? (
            <div className="flex flex-col gap-1">
              {summary.hops.map((hop, idx) => {
                const s = hop.summary
                const val = !s || s.kind === 'disabled'
                  ? '未开启'
                  : s.kind === 'pending'
                    ? '等待探测'
                    : s.kind === 'ok'
                      ? `${s.minMs ?? 0}ms`
                      : s.errorText || '异常'
                return (
                  <div key={`${hop.forwardId}-${idx}`} className="flex items-center justify-between gap-3">
                    <span className="truncate">{hop.label}</span>
                    <span className="tabular-mono shrink-0 opacity-90">{val}</span>
                  </div>
                )
              })}
            </div>
          ) : (
            <div className="flex flex-col gap-1">
              {summary.ownSummary.targets.map((t, idx) => (
                <div key={`${t.addr}-${idx}`} className="flex items-center justify-between gap-3">
                  <span className="tabular-mono truncate">{t.addr}</span>
                  <span className="tabular-mono shrink-0 opacity-90">
                    {!t.hasSample ? '等待探测' : t.ok ? `${t.latencyMs}ms` : t.errorText}
                  </span>
                </div>
              ))}
            </div>
          )}
          {probeTimeLabel && (
            <div className="mt-1.5 border-t border-background/15 pt-1 text-[11px] opacity-75">
              探测时间：{probeTimeLabel}
            </div>
          )}
        </div>
      </span>
    )
  }

  // 探测成功
  const ms = summary.latencyMs ?? 0
  const toneClass = getLatencyToneClass(ms)
  const isMultiTarget = !summary.isMultiHop && summary.totalCount > 1

  return (
    <span tabIndex={0} className="group relative inline-flex cursor-default items-center gap-1">
      <span className={`tabular-mono text-[12.5px] font-semibold ${toneClass}`}>{ms}ms</span>
      {isMultiTarget && (
        <span className="tabular-mono text-[11px] text-muted-foreground">
          · {summary.okCount}/{summary.totalCount}
        </span>
      )}
      {summary.isMultiHop && (
        <span className="rounded bg-muted px-1 py-0 text-[10px] font-medium text-muted-foreground">
          估算
        </span>
      )}
      <div className="pointer-events-none absolute right-0 top-[calc(100%+6px)] z-40 hidden min-w-[220px] max-w-[300px] rounded-[8px] bg-foreground p-2.5 text-[11.5px] leading-snug text-background shadow-lg group-hover:block group-focus-within:block whitespace-normal">
        {summary.isMultiHop ? (
          <>
            <div className="mb-1 font-medium opacity-85">端到端延迟估算（各跳之和）</div>
            <div className="flex flex-col gap-1">
              {summary.hops.map((hop, idx) => {
                const s = hop.summary
                const val = s?.kind === 'ok' ? `${s.minMs ?? 0}ms` : s?.errorText || '—'
                return (
                  <div key={`${hop.forwardId}-${idx}`} className="flex items-center justify-between gap-3">
                    <span className="truncate">{hop.label}</span>
                    <span className="tabular-mono shrink-0 opacity-90">{val}</span>
                  </div>
                )
              })}
            </div>
          </>
        ) : (
          <div className="flex flex-col gap-1">
            {summary.ownSummary.targets.map((t, idx) => (
              <div key={`${t.addr}-${idx}`} className="flex items-center justify-between gap-3">
                <span className="tabular-mono truncate">{t.addr}</span>
                <span className="tabular-mono shrink-0 opacity-90">
                  {!t.hasSample ? '等待探测' : t.ok ? `${t.latencyMs}ms` : t.errorText}
                </span>
              </div>
            ))}
          </div>
        )}
        {probeTimeLabel && (
          <div className="mt-1.5 border-t border-background/15 pt-1 text-[11px] opacity-75">
            探测时间：{probeTimeLabel}
          </div>
        )}
      </div>
    </span>
  )
}

export function ForwardTargetsCell({ forward }: { forward: Forward }) {
  if (forward.relay_inbound || forward.relay_forward_id || (forward.chain?.hops?.length ?? 0) > 0) {
    return <RelayTargetLink forward={forward} />
  }
  const first = forward.targets[0]
  if (!first) return <span className="text-muted-foreground">—</span>

  const hMap = new Map(forward.health.map((h) => [h.addr, h]))
  const extra = forward.targets.length - 1
  const subText = forward.targets.length > 1 ? `${forward.targets.length} 个目标` : '单目标'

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
                  const wTxt = `w=${t.weight || 1} · `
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
