import { useEffect, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowUpCircle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  MoreHorizontal,
  Pencil,
  RefreshCw,
  Stethoscope,
  Trash2,
} from 'lucide-react'
import type { ConfigResult, NodeItem } from '@/api/nodes'
import { formatPortGuardStateLabel } from '@/api/portGuard'
import { fmtTime } from '@/lib/format'
import { formatBindErrorMessage } from '@/lib/inboundOrder'
import { getNodeConnectionState } from '@/lib/nodeStatus'
import { useCopyFeedback } from '@/lib/clipboard'
import { isValidNodeAddress, isValidRFC1123Host } from '@/lib/nodeAddress'
import { countryCodeToFlag } from '@/lib/protocols'
import { formatRegionDisplay } from './nodeRegions'
import { cn } from '@/lib/utils'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { DetailPageHeader } from '@/components/ui/detail-page-header'
import { IpWithGeo } from '@/components/IpWithGeo'

function isIPv4Literal(raw: string): boolean {
  const parts = raw.trim().split('.')
  if (parts.length !== 4) return false
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255)
}

export function NodeDetailHeader({
  node,
  cfgRes,
  upgradable,
  latestUpgradeVersion,
  upgradeBusy,
  resyncPending,
  onUpgrade,
  onDiag,
  onEdit,
  onResync,
  onResetToken,
  onDelete,
  onOpenInstall,
}: {
  node: NodeItem
  cfgRes: ConfigResult | null | undefined
  upgradable: boolean
  latestUpgradeVersion: string
  upgradeBusy: boolean
  resyncPending: boolean
  onUpgrade: () => void
  onDiag: () => void
  onEdit: () => void
  onResync: () => void
  onResetToken: () => void
  onDelete: () => void
  onOpenInstall?: () => void
}) {
  const [moreOpen, setMoreOpen] = useState(false)
  const { copied: addrCopied, copy: copyAddress } = useCopyFeedback(1600)
  const moreMenuRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!moreOpen) return
    const onDocClick = (e: MouseEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(e.target as Node)) {
        setMoreOpen(false)
      }
    }
    document.addEventListener('mousedown', onDocClick)
    return () => document.removeEventListener('mousedown', onDocClick)
  }, [moreOpen])

  const revOk = node.applied_rev === node.revision
  const cfgFailed = Boolean(cfgRes && !cfgRes.ok)
  const cfgWarnings = cfgRes && cfgRes.ok && (cfgRes.errors?.length ?? 0) > 0 ? cfgRes.errors ?? [] : []
  const ipMismatch = Boolean(
    node.address &&
      node.reported_ipv4 &&
      isIPv4Literal(node.address) &&
      node.address.trim() !== node.reported_ipv4.trim(),
  )

  const handleCopyAddress = () => {
    if (!node.address) return
    void copyAddress(node.address, '服务器地址')
  }

  return (
    <>
      <DetailPageHeader
        title={
          <>
            <StatusDot
              variant={
                getNodeConnectionState(node) === 'online'
                  ? 'success'
                  : getNodeConnectionState(node) === 'pending'
                    ? 'warning'
                    : 'destructive'
              }
            />
            {countryCodeToFlag(node.effective_country_code) && (
              <span
                title={
                  node.country_code
                    ? `手动地区：${formatRegionDisplay(node.country_code)}`
                    : `自动识别地区：${formatRegionDisplay(node.effective_country_code)}`
                }
              >
                {countryCodeToFlag(node.effective_country_code)}
              </span>
            )}
            <span className="truncate">{node.name}</span>
          </>
        }
        badges={
          <>
            {getNodeConnectionState(node) === 'pending' ? (
              <Badge variant="warning" title="尚未安装 Agent">
                等待接入
              </Badge>
            ) : cfgFailed ? (
              <Badge variant="destructive">配置应用失败</Badge>
            ) : cfgWarnings.length > 0 ? (
              <Badge variant="warning">配置存在告警</Badge>
            ) : !revOk ? (
              <Badge variant="warning">配置同步中</Badge>
            ) : null}
            {node.port_guard_state &&
              node.port_guard_state !== 'off' &&
              node.port_guard_state !== 'off_local' && (
                <Badge variant={formatPortGuardStateLabel(node.port_guard_state).variant}>
                  端口防护：{formatPortGuardStateLabel(node.port_guard_state).label}
                </Badge>
              )}
          </>
        }
        summary={
          <span className="tabular-mono flex flex-wrap items-center gap-x-2 gap-y-1">
            {node.address ? (
              <span className="inline-flex items-center gap-1">
                <IpWithGeo ip={node.address} inline />
                <button
                  type="button"
                  onClick={() => void handleCopyAddress()}
                  title={addrCopied ? '已复制' : '复制服务器地址'}
                  aria-label="复制服务器地址"
                  className="inline-flex size-5 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
                >
                  {addrCopied ? <Check className="size-3 text-success" /> : <Copy className="size-3" />}
                </button>
              </span>
            ) : (
              <Badge variant="warning">等待 Agent 上报</Badge>
            )}
            {ipMismatch && (
              <Badge variant="warning" title={`Agent 上报 IPv4：${node.reported_ipv4}`}>
                上报 IP 与地址不一致
              </Badge>
            )}
            <span>· Agent {node.agent_version || '—'}</span>
            {getNodeConnectionState(node) === 'pending' ? (
              <span className="inline-flex items-center gap-1.5">
                <span>· 尚未安装 Agent</span>
                {onOpenInstall ? (
                  <button
                    type="button"
                    onClick={onOpenInstall}
                    className="cursor-pointer font-sans text-primary-ink hover:underline"
                  >
                    查看安装命令
                  </button>
                ) : null}
              </span>
            ) : (
              <span>· 最近心跳 {fmtTime(node.last_seen_at, 'relative')}</span>
            )}
          </span>
        }
        actions={
          <>
            {upgradable && (
              <Button
                variant="outline"
                size="sm"
                disabled={!node.online || upgradeBusy}
                title={!node.online ? '服务器离线，无法在线升级' : undefined}
                onClick={onUpgrade}
              >
                {upgradeBusy ? <Loader2 className="animate-spin" /> : <ArrowUpCircle />}
                {upgradeBusy ? '升级中…' : `升级到 ${latestUpgradeVersion}`}
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={onDiag}>
              <Stethoscope />
              诊断
            </Button>
            <Button variant="outline" size="sm" onClick={onEdit}>
              <Pencil />
              编辑服务器
            </Button>
            <div className="relative" ref={moreMenuRef}>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-haspopup="menu"
                aria-expanded={moreOpen}
                onClick={() => setMoreOpen((v) => !v)}
              >
                <MoreHorizontal />
                更多
              </Button>
              {moreOpen && (
                <div
                  role="menu"
                  className="absolute right-0 z-30 mt-1.5 w-44 rounded-[8px] border border-border bg-card p-1 shadow-lg"
                >
                  <button
                    type="button"
                    role="menuitem"
                    disabled={!node.online || resyncPending}
                    onClick={() => {
                      setMoreOpen(false)
                      onResync()
                    }}
                    className="flex w-full cursor-pointer items-center gap-2 rounded-[6px] px-2.5 py-2 text-left text-[13px] text-foreground hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <RefreshCw className={cn('size-3.5', resyncPending && 'animate-spin')} />
                    <span>重新下发配置</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setMoreOpen(false)
                      onResetToken()
                    }}
                    className="flex w-full cursor-pointer items-center gap-2 rounded-[6px] px-2.5 py-2 text-left text-[13px] text-foreground hover:bg-muted"
                  >
                    <KeyRound className="size-3.5" />
                    <span>重置令牌</span>
                  </button>
                </div>
              )}
            </div>
            <Button variant="destructive-outline" size="sm" onClick={onDelete}>
              <Trash2 />
              删除
            </Button>
          </>
        }
      />

      {node.address && !isValidRFC1123Host(node.address) ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px] text-destructive">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-[18px] shrink-0" />
            <div>
              <div className="font-semibold">服务器地址无效，订阅将无法连接</div>
              <div className="mt-0.5 text-[12px]">
                当前地址「<span className="tabular-mono font-medium">{node.address}</span>
                」不是合法的域名、IPv4 或 IPv6，请修改为正确的服务器地址。
              </div>
            </div>
          </div>
          <Button variant="destructive-outline" size="sm" onClick={onEdit}>
            立即编辑
          </Button>
        </div>
      ) : node.address && !isValidNodeAddress(node.address) ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-3 text-[13px] text-warning">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 size-[18px] shrink-0" />
            <div>
              <div className="font-semibold">服务器地址不是完整域名或 IP，客户端可能无法解析</div>
              <div className="mt-0.5 text-[12px]">
                当前地址「<span className="tabular-mono font-medium">{node.address}</span>
                」为单标签主机名，若用于外部客户端订阅请改为完整域名或公网 IP。
              </div>
            </div>
          </div>
          <Button variant="outline" size="sm" onClick={onEdit}>
            编辑服务器
          </Button>
        </div>
      ) : null}

      {cfgFailed && cfgRes && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px] text-destructive">
          <AlertTriangle className="mt-0.5 size-[18px] shrink-0" />
          <div>
            <div className="font-semibold">配置应用失败</div>
            {cfgRes.errors?.map((e, i) => {
              const parsed = formatBindErrorMessage(e.error)
              return (
                <div
                  key={i}
                  className={
                    parsed.translated
                      ? 'mt-0.5 text-[12px] break-all'
                      : 'tabular-mono mt-0.5 text-[12px] break-all'
                  }
                  title={parsed.raw || undefined}
                >
                  [{e.tag}] {parsed.friendly}
                </div>
              )
            })}
          </div>
        </div>
      )}

      {!cfgFailed && cfgRes && cfgWarnings.length > 0 && (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-3 text-[13px] text-warning">
          <AlertTriangle className="mt-0.5 size-[18px] shrink-0" />
          <div>
            <div className="font-semibold">配置存在运行告警</div>
            {cfgWarnings.map((e, i) => (
              <div key={i} className="tabular-mono mt-0.5 text-[12px] break-all">
                [{e.tag}] {e.error}
              </div>
            ))}
          </div>
        </div>
      )}
    </>
  )
}
