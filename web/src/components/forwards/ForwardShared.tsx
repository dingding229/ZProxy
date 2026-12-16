import { Fragment, type ReactNode } from 'react'
import { Link } from '@tanstack/react-router'
import type { Forward, TargetHealth } from '@/api/types'
import { fmtTime } from '@/lib/format'
import { formatBindErrorMessage } from '@/lib/inboundOrder'
import {
  formatForwardListen,
  formatForwardNetwork,
  formatForwardTargetChain,
  getForwardHopCount,
  getForwardLandingInboundId,
  getForwardTargetChainSegments,
  getLatencyToneClass,
  isUdpOnlyForward,
  summarizeForwardLatency,
  summarizeForwardOwnLatency,
  FORWARD_HEALTH_ERROR_ZH,
} from '@/lib/relays'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Tooltip } from '@/components/ui/tooltip'

const RICH_TOOLTIP_CLASS =
  'min-w-[220px] max-w-[300px] rounded-[8px] p-2.5 text-left text-[11.5px] font-normal leading-snug text-background shadow-lg'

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
        服务器离线
      </Badge>
    )
  }
  if (forward.status === 'error') {
    const parsed = formatBindErrorMessage(forward.error, forward.port)
    const displayErr = parsed.friendly || '应用配置失败'
    const badge = (
      <Badge variant="destructive" title={parsed.raw || displayErr}>
        <StatusDot variant="destructive" />
        错误
      </Badge>
    )
    if (!forward.error) return badge
    return (
      <Tooltip
        content={
          parsed.translated ? (
            <div className="flex flex-col gap-1">
              <span>{parsed.friendly}</span>
              <span className="tabular-mono text-[10.5px] opacity-75">{parsed.raw}</span>
            </div>
          ) : (
            parsed.friendly
          )
        }
        side="top"
        contentClassName="max-w-[280px] rounded-[8px] px-2.5 py-2 text-left text-[12px] font-normal leading-snug text-background shadow-lg"
      >
        {badge}
      </Tooltip>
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
  sendThrough,
  sendThroughStatus,
  hideNetwork = false,
}: {
  listen: string
  port: number
  portEnd?: number | null
  publicPort?: number | null
  network: string
  sendThrough?: string
  sendThroughStatus?: string
  hideNetwork?: boolean
}) {
  const netLabel = formatForwardNetwork(network)
  const st = (sendThrough ?? '').trim()
  return (
    <div className="min-w-0">
      <div className="tabular-mono text-[12px] font-semibold leading-snug whitespace-normal break-words">
        {formatForwardListen(listen, port, portEnd, publicPort)}
      </div>
      {st && (
        <div
          className="tabular-mono mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground"
          title={sendThroughStatus === 'stripped' ? `出口 IP ${st}（旧 Agent 未生效）` : `出口 IP：${st}`}
        >
          <span className="truncate">出口 {st}</span>
          {sendThroughStatus === 'stripped' && (
            <Badge variant="warning" className="px-1 py-0 text-[10px]">
              未生效
            </Badge>
          )}
        </div>
      )}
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
            } else if (hopSum.kind === 'dns_only') {
              hopLatencyNode = (
                <span className="text-[11px] text-muted-foreground">(仅 DNS)</span>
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

function formatHopStatusValue(s: ReturnType<typeof summarizeForwardOwnLatency> | null): string {
  if (!s || s.kind === 'disabled') return '未开启'
  if (s.kind === 'no_users') return '未分配用户，暂不探测'
  if (s.kind === 'pending') return '等待探测'
  if (s.kind === 'dns_only') return '仅 DNS 检查'
  if (s.kind === 'ok') return `${s.minMs ?? 0}ms`
  return s.errorText || '异常'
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
    const tipContent = (
      <>
        <div>开启健康检查后显示延迟</div>
        {canEnable && <div className="mt-0.5 opacity-75">点击「—」一键开启</div>}
      </>
    )
    return (
      <Tooltip
        content={tipContent}
        side="top"
        contentClassName="max-w-[240px] rounded-[8px] px-2.5 py-2 text-left text-[11.5px] font-normal leading-snug text-background shadow-lg"
      >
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
          <span tabIndex={0} className="tabular-mono text-[12px] text-muted-foreground">
            —
          </span>
        )}
      </Tooltip>
    )
  }

  // 多跳部分未探测
  if (summary.kind === 'partial_disabled') {
    const canEnableSelf = !forward.health_check && Boolean(onEnableHealthCheck)
    const tipContent = (
      <>
        <div className="mb-1 font-medium opacity-85">链路各跳探测状态</div>
        <div className="flex flex-col gap-1">
          {summary.hops.map((hop, idx) => (
            <div key={`${hop.forwardId}-${idx}`} className="flex items-center justify-between gap-3">
              <span className="truncate">{hop.label}</span>
              <span className="tabular-mono shrink-0 opacity-90">{formatHopStatusValue(hop.summary)}</span>
            </div>
          ))}
        </div>
        {canEnableSelf && (
          <div className="mt-1.5 border-t border-background/15 pt-1 opacity-75">点击开启本跳健康检查</div>
        )}
      </>
    )
    return (
      <Tooltip content={tipContent} side="top" contentClassName={RICH_TOOLTIP_CLASS}>
        {canEnableSelf ? (
          <button
            type="button"
            onClick={() => onEnableHealthCheck?.(forward)}
            className="cursor-pointer rounded px-1 py-0.5 text-[12px] text-muted-foreground underline decoration-dotted underline-offset-2 hover:bg-muted hover:text-foreground"
          >
            部分未探测
          </button>
        ) : (
          <span tabIndex={0} className="cursor-default text-[12px] text-muted-foreground">
            部分未探测
          </span>
        )}
      </Tooltip>
    )
  }

  // 端口段转发尚未分配任何用户，尚无实际监听/探测端口
  if (summary.kind === 'no_users') {
    return (
      <span
        className="text-[12px] text-muted-foreground"
        title="该端口段转发所指向的落地入站尚未分配用户，分配用户后将自动开始探测"
      >
        未分配用户，暂不探测
      </span>
    )
  }

  // 等待首次探测
  if (summary.kind === 'pending') {
    return <span className="tabular-mono text-[12px] text-muted-foreground">等待探测</span>
  }

  const probeTimeLabel = summary.checkedAt > 0 ? fmtTime(summary.checkedAt, 'relative') : ''
  const isSelfUdp = isUdpOnlyForward(forward)

  // 纯 UDP 转发仅执行 DNS 检查，无端到端 RTT 延迟
  if (summary.kind === 'dns_only') {
    const tipContent = (
      <>
        <div className="mb-1 font-medium opacity-85">纯 UDP 转发仅执行 DNS 解析检查</div>
        <div className="mb-1.5 text-[11px] opacity-80">不探测目标 UDP 端口往返延迟，不参与多跳 RTT 求和</div>
        {summary.isMultiHop ? (
          <div className="flex flex-col gap-1">
            {summary.hops.map((hop, idx) => (
              <div key={`${hop.forwardId}-${idx}`} className="flex items-center justify-between gap-3">
                <span className="truncate">{hop.label}</span>
                <span className="tabular-mono shrink-0 opacity-90">{formatHopStatusValue(hop.summary)}</span>
              </div>
            ))}
          </div>
        ) : (
          <div className="flex flex-col gap-1">
            {summary.ownSummary.targets.map((t, idx) => (
              <div key={`${t.addr}-${idx}`} className="flex items-center justify-between gap-3">
                <span className="tabular-mono truncate">{t.addr}</span>
                <span className="tabular-mono shrink-0 opacity-90">
                  {!t.hasSample ? '等待探测' : t.ok ? 'DNS 正常' : t.errorText}
                </span>
              </div>
            ))}
          </div>
        )}
        {probeTimeLabel && (
          <div className="mt-1.5 border-t border-background/15 pt-1 text-[11px] opacity-75">
            检查时间：{probeTimeLabel}
          </div>
        )}
      </>
    )
    return (
      <Tooltip content={tipContent} side="top" contentClassName={RICH_TOOLTIP_CLASS}>
        <span tabIndex={0} className="cursor-default text-[12px] text-muted-foreground">
          仅 DNS 检查
        </span>
      </Tooltip>
    )
  }

  // 探测失败
  if (summary.kind === 'error') {
    const tipContent = (
      <>
        {summary.isMultiHop ? (
          <div className="flex flex-col gap-1">
            {summary.hops.map((hop, idx) => (
              <div key={`${hop.forwardId}-${idx}`} className="flex items-center justify-between gap-3">
                <span className="truncate">{hop.label}</span>
                <span className="tabular-mono shrink-0 opacity-90">{formatHopStatusValue(hop.summary)}</span>
              </div>
            ))}
          </div>
        ) : (
          <div className="flex flex-col gap-1">
            {summary.ownSummary.targets.map((t, idx) => (
              <div key={`${t.addr}-${idx}`} className="flex items-center justify-between gap-3">
                <span className="tabular-mono truncate">{t.addr}</span>
                <span className="tabular-mono shrink-0 opacity-90">
                  {!t.hasSample ? '等待探测' : t.ok ? (isSelfUdp ? 'DNS 正常' : `${t.latencyMs}ms`) : t.errorText}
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
      </>
    )
    return (
      <Tooltip content={tipContent} side="top" contentClassName={RICH_TOOLTIP_CLASS}>
        <span tabIndex={0} className="cursor-default text-[12px] font-medium text-destructive">
          {summary.errorText || '异常'}
        </span>
      </Tooltip>
    )
  }

  // 探测成功
  const ms = summary.latencyMs ?? 0
  const toneClass = getLatencyToneClass(ms)
  const isMultiTarget = !summary.isMultiHop && summary.totalCount > 1

  const tipContent = (
    <>
      {summary.isMultiHop ? (
        <>
          <div className="mb-1 font-medium opacity-85">端到端延迟估算（各跳之和）</div>
          <div className="flex flex-col gap-1">
            {summary.hops.map((hop, idx) => (
              <div key={`${hop.forwardId}-${idx}`} className="flex items-center justify-between gap-3">
                <span className="truncate">{hop.label}</span>
                <span className="tabular-mono shrink-0 opacity-90">{formatHopStatusValue(hop.summary)}</span>
              </div>
            ))}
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
    </>
  )

  return (
    <Tooltip content={tipContent} side="top" contentClassName={RICH_TOOLTIP_CLASS}>
      <span tabIndex={0} className="inline-flex cursor-default items-center gap-1">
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
      </span>
    </Tooltip>
  )
}

export function ForwardTargetsCell({
  forward,
  forwardMap,
}: {
  forward: Forward
  forwardMap?: Map<number, Forward>
}) {
  if (forward.relay_inbound || forward.relay_forward_id || (forward.chain?.hops?.length ?? 0) > 0) {
    return <RelayTargetLink forward={forward} forwardMap={forwardMap} />
  }
  const first = forward.targets[0]
  if (!first) return <span className="text-muted-foreground">—</span>

  const hMap = new Map(forward.health.map((h) => [h.addr, h]))
  const extra = forward.targets.length - 1
  const subText = forward.targets.length > 1 ? `${forward.targets.length} 个目标` : '单目标'
  const isUdpOnly = isUdpOnlyForward(forward)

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
          <Tooltip
            side="top"
            contentClassName={RICH_TOOLTIP_CLASS}
            content={
              <div className="flex flex-col gap-1">
                {forward.targets.map((t, idx) => {
                  const h = hMap.get(t.addr)
                  const st = !forward.health_check
                    ? '未探测'
                    : !h
                      ? '等待'
                      : h.ok
                        ? isUdpOnly
                          ? '仅 DNS'
                          : `${h.latency_ms}ms`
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
            }
          >
            <span
              tabIndex={0}
              className="inline-flex cursor-default items-center rounded-full border border-border bg-muted px-1.5 py-0 text-[11px] font-medium text-foreground-secondary"
            >
              +{extra}
            </span>
          </Tooltip>
        )}
      </div>
      <div className="mt-0.5 text-[11px] text-muted-foreground">{subText}</div>
    </div>
  )
}
