import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Plus,
  RotateCcw,
  Terminal,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import {
  buildNftablesForwardScript,
  computeUserTargetPorts,
  formatExtEntryPath,
  formatExtHostPort,
  formatPortDisplay,
} from '@/lib/extEntries'
import { copyText } from '@/lib/clipboard'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { cn } from '@/lib/utils'
import {
  isExtEntryDraftModified,
  type ExtEntryDraft,
  type ExtEntryTargetContext,
  type UserPortOption,
} from './useExtEntriesDraft'

interface ExtEntriesInlineSectionProps {
  drafts: ExtEntryDraft[]
  initialized?: boolean
  activeCount: number
  loading: boolean
  loadError?: unknown
  onRetry?: () => void
  target: ExtEntryTargetContext
  userPorts: UserPortOption[]
  portRangeChangedWarning?: boolean
  onAdd: () => void
  onUpdate: (localKey: string, patch: Partial<ExtEntryDraft>) => void
  onToggleExpand: (localKey: string) => void
  onMarkDeleted: (localKey: string) => void
  onUndoDelete: (localKey: string) => void
}

function ExtEntryDraftRow({
  draft,
  target,
  userPorts,
  onUpdate,
  onToggleExpand,
  onMarkDeleted,
  onUndoDelete,
}: {
  draft: ExtEntryDraft
  target: ExtEntryTargetContext
  userPorts: UserPortOption[]
  onUpdate: (patch: Partial<ExtEntryDraft>) => void
  onToggleExpand: () => void
  onMarkDeleted: () => void
  onUndoDelete: () => void
}) {
  const [copiedCmd, setCopiedCmd] = useState(false)
  const isRangeTarget = target.portSpan > 1
  const isUserBound = isRangeTarget && draft.scope === 'user'
  const effectiveSpan = isUserBound ? 1 : Math.max(1, target.portSpan)

  const selectedUserOpt = useMemo(
    () => (draft.userId ? userPorts.find((u) => u.userId === draft.userId) ?? null : null),
    [draft.userId, userPorts],
  )

  const resolvedUserName = selectedUserOpt?.userName || draft.userName || (draft.userId ? `用户 #${draft.userId}` : '')
  const resolvedUserPort = selectedUserOpt?.port || draft.userPort || 0
  const showUnassignedWarn =
    isUserBound &&
    Boolean(draft.userPortUnassigned) &&
    !selectedUserOpt

  const parsedPort = Number.parseInt(draft.portStr.trim(), 10)
  const validPort = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
  const portRangeEnd = validPort && effectiveSpan > 1 ? parsedPort + effectiveSpan - 1 : 0
  const portRangeOverflow = validPort && effectiveSpan > 1 && portRangeEnd > 65535

  const resolvedTargets = useMemo(() => {
    if (isUserBound && resolvedUserPort > 0) {
      const mapped = computeUserTargetPorts({
        landingPortStart: target.landingInboundPort ?? target.targetListenPort,
        userPort: resolvedUserPort,
        directListenPort: target.targetListenPort,
        directPublicPort: target.targetPublicPort,
      })
      return {
        listenPort: mapped.listenPort,
        publicPort: mapped.publicPort,
        span: 1,
      }
    }
    return {
      listenPort: target.targetListenPort,
      publicPort: target.targetPublicPort ?? 0,
      span: effectiveSpan,
    }
  }, [isUserBound, resolvedUserPort, target, effectiveSpan])

  const previewPath = useMemo(() => {
    const extHost = draft.host.trim() || '203.0.113.5'
    const extPort = validPort ? parsedPort : 30001
    return formatExtEntryPath({
      host: extHost,
      port: extPort,
      port_span: resolvedTargets.span,
      user_id: isUserBound ? draft.userId : null,
      user_name: isUserBound ? resolvedUserName : '',
      user_port: isUserBound ? resolvedUserPort : 0,
      forward_id: target.kind === 'forward' ? target.id : null,
      target_node_name: target.targetNodeName,
      target_listen_port: resolvedTargets.listenPort,
      landing_node_name: target.landingNodeName ?? target.targetNodeName,
      landing_inbound_port: target.landingInboundPort ?? target.targetListenPort,
      landing_inbound_port_end: target.landingInboundPortEnd,
      chain: target.chain,
    })
  }, [
    draft.host,
    draft.userId,
    validPort,
    parsedPort,
    resolvedTargets,
    isUserBound,
    resolvedUserName,
    resolvedUserPort,
    target,
  ])

  const nftInfo = useMemo(() => {
    const extPort = validPort ? parsedPort : 30001
    return buildNftablesForwardScript({
      extPort,
      previousExtPort: draft.existing?.port,
      targetAddress: draft.existing?.target_node_address || target.targetNodeAddress,
      targetRelayAddress: draft.existing?.target_node_relay_address || target.targetNodeRelayAddress,
      targetReportedIPv4: draft.existing?.target_node_reported_ipv4 || target.targetNodeReportedIPv4,
      targetReportedIPv6: draft.existing?.target_node_reported_ipv6 || target.targetNodeReportedIPv6,
      targetListenPort: resolvedTargets.listenPort,
      targetPublicPort: resolvedTargets.publicPort,
      network: draft.existing?.target_network || target.targetNetwork,
      portSpan: resolvedTargets.span,
      isForwardTarget: target.kind === 'forward',
    })
  }, [draft.existing, target, validPort, parsedPort, resolvedTargets])

  const modified = isExtEntryDraftModified(draft, isRangeTarget)

  if (draft.deleted) {
    return (
      <div
        data-ext-entry-row={draft.localKey}
        data-ext-entry-deleted="true"
        className="flex items-center justify-between gap-2 rounded-[6px] border border-dashed border-border bg-muted/40 px-2.5 py-1.5 text-[12.5px]"
      >
        <div className="min-w-0 truncate text-muted-foreground line-through">
          <span>{draft.name || '未命名外部入口'}</span>
          {draft.host && (
            <span className="ml-2 tabular-mono text-[11.5px]">
              {formatExtHostPort(draft.host, validPort ? parsedPort : 0, effectiveSpan)}
            </span>
          )}
        </div>
        <Button
          type="button"
          size="xs"
          variant="ghost"
          onClick={onUndoDelete}
          className="h-6 shrink-0 px-2 text-[12px] text-primary-ink"
        >
          <RotateCcw className="size-3" />
          撤销
        </Button>
      </div>
    )
  }

  const userOptions = [
    ...userPorts.map((u) => ({
      value: String(u.userId),
      label: `${u.userName} → :${u.port}`,
    })),
    ...(draft.userId && !selectedUserOpt
      ? [
          {
            value: String(draft.userId),
            label: `${resolvedUserName}（端口未分配）`,
          },
        ]
      : []),
  ]

  async function handleCopyCmd() {
    const ok = await copyText(nftInfo.script)
    if (ok) {
      setCopiedCmd(true)
      toast.success('已复制 nftables 转发命令')
      setTimeout(() => setCopiedCmd(false), 1800)
    } else {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <div
      data-ext-entry-row={draft.localKey}
      className={cn(
        'rounded-[6px] border bg-card transition-colors',
        draft.error ? 'border-destructive-border' : 'border-border',
      )}
    >
      {/* Compact Row Header */}
      <div className="flex items-start justify-between gap-2 px-2.5 py-1.5 sm:items-center">
        <button
          type="button"
          onClick={onToggleExpand}
          className="flex min-w-0 flex-1 items-start gap-1.5 text-left text-[12.5px] cursor-pointer sm:items-center"
        >
          {draft.expanded ? (
            <ChevronDown className="mt-0.5 size-3.5 shrink-0 text-muted-foreground sm:mt-0" />
          ) : (
            <ChevronRight className="mt-0.5 size-3.5 shrink-0 text-muted-foreground sm:mt-0" />
          )}
          <div className="flex min-w-0 flex-1 flex-col gap-0.5 sm:flex-row sm:flex-wrap sm:items-center sm:gap-1.5">
            <div className="flex min-w-0 items-center gap-1.5">
              <StatusDot variant={draft.enabled ? 'success' : 'muted'} />
              <span className="truncate font-medium text-foreground">
                {draft.name.trim() || '新外部入口'}
              </span>
              {isUserBound && resolvedUserName && (
                <Badge variant="default" className="shrink-0 px-1.5 py-0 text-[10px]">
                  仅 {resolvedUserName}
                </Badge>
              )}
              {showUnassignedWarn && (
                <Badge variant="warning" className="shrink-0 px-1.5 py-0 text-[10px]">
                  用户端口未分配
                </Badge>
              )}
              {draft.existingId === null ? (
                <Badge variant="teal" className="shrink-0 px-1.5 py-0 text-[10px]">
                  待新增
                </Badge>
              ) : modified ? (
                <Badge variant="warning" className="shrink-0 px-1.5 py-0 text-[10px]">
                  已修改
                </Badge>
              ) : null}
            </div>
            {draft.host.trim() && (
              <span
                data-ext-entry-endpoint
                className="tabular-mono break-all text-[11.5px] text-muted-foreground"
              >
                {formatExtHostPort(draft.host, validPort ? parsedPort : 0, effectiveSpan)}
              </span>
            )}
          </div>
        </button>

        <Button
          type="button"
          size="xs"
          variant="ghost"
          aria-label={`删除外部入口 ${draft.name || draft.localKey}`}
          title="标记删除（保存时生效）"
          onClick={onMarkDeleted}
          className="h-6 w-6 shrink-0 p-0 text-muted-foreground hover:text-destructive"
        >
          <Trash2 className="size-3.5" />
        </Button>
      </div>

      {/* In-Place Expanded Form Body */}
      {draft.expanded && (
        <div className="flex flex-col gap-2.5 border-t border-border px-2.5 py-2.5">
          {draft.error && (
            <div
              role="alert"
              data-ext-entry-error
              className="rounded-[6px] border border-destructive-border bg-destructive-soft px-2.5 py-1.5 text-[12px] text-destructive"
            >
              {draft.error}
            </div>
          )}

          {showUnassignedWarn && (
            <div className="flex items-center gap-1.5 rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-1.5 text-[12px] text-warning">
              <AlertTriangle className="size-3.5 shrink-0" />
              <span>用户端口未分配，请确认该用户已授权此入站或改选其他用户 / 整段端口。</span>
            </div>
          )}

          {/* Row 1: Name | External Host | External Port */}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)_116px]">
            <div className="flex flex-col gap-1">
              <Label htmlFor={`ext-name-${draft.localKey}`} className="text-[11.5px]">
                名称
              </Label>
              <Input
                id={`ext-name-${draft.localKey}`}
                placeholder="如：Demo 外部入口"
                value={draft.name}
                maxLength={64}
                onChange={(e) => onUpdate({ name: e.target.value })}
              />
            </div>

            <div className="flex flex-col gap-1">
              <Label htmlFor={`ext-host-${draft.localKey}`} className="text-[11.5px]">
                外部地址
              </Label>
              <Input
                id={`ext-host-${draft.localKey}`}
                className="tabular-mono"
                placeholder="203.0.113.5 或域名"
                value={draft.host}
                onChange={(e) => onUpdate({ host: e.target.value })}
              />
            </div>

            <div className="flex flex-col gap-1">
              <Label htmlFor={`ext-port-${draft.localKey}`} className="text-[11.5px]">
                {effectiveSpan > 1 ? '外部起始端口' : '外部端口'}
              </Label>
              <Input
                id={`ext-port-${draft.localKey}`}
                type="number"
                min={1}
                max={65535}
                className="tabular-mono"
                placeholder={effectiveSpan > 1 ? '31000' : '30001'}
                value={draft.portStr}
                onChange={(e) => onUpdate({ portStr: e.target.value })}
              />
            </div>
          </div>

          {/* Port-range target scope selector */}
          {isRangeTarget && (
            <div className="flex flex-col gap-1.5 rounded-[6px] border border-border bg-muted/40 px-2.5 py-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11.5px] font-medium text-foreground-secondary">转发范围</span>
                <div className="inline-flex rounded-[6px] border border-border bg-card p-0.5 text-[11.5px]">
                  <button
                    type="button"
                    disabled={userPorts.length === 0}
                    data-ext-scope="user"
                    onClick={() => {
                      const single = userPorts.length === 1 ? userPorts[0] : null
                      const existingSelected = draft.userId
                        ? userPorts.find((u) => u.userId === draft.userId) ?? null
                        : null
                      const picked = existingSelected ?? single
                      onUpdate({
                        scope: 'user',
                        userId: picked ? picked.userId : null,
                        userName: picked ? picked.userName : '',
                        userPort: picked ? picked.port : 0,
                      })
                    }}
                    className={cn(
                      'rounded-[4px] px-2 py-0.5 transition-colors',
                      draft.scope === 'user'
                        ? 'bg-primary text-primary-foreground font-medium'
                        : 'text-muted-foreground hover:text-foreground',
                      userPorts.length === 0 ? 'cursor-not-allowed opacity-45' : 'cursor-pointer',
                    )}
                  >
                    指定用户的端口
                  </button>
                  <button
                    type="button"
                    data-ext-scope="range"
                    onClick={() =>
                      onUpdate({
                        scope: 'range',
                        userId: null,
                        userName: '',
                        userPort: 0,
                      })
                    }
                    className={cn(
                      'rounded-[4px] px-2 py-0.5 transition-colors cursor-pointer',
                      draft.scope === 'range'
                        ? 'bg-primary text-primary-foreground font-medium'
                        : 'text-muted-foreground hover:text-foreground',
                    )}
                  >
                    整段端口
                  </button>
                </div>
              </div>

              {userPorts.length === 0 && (
                <p className="text-[11.5px] text-muted-foreground">
                  落地入站暂无已分配用户端口，无法指定单用户，仅支持整段端口转发。
                </p>
              )}

              {draft.scope === 'user' && userOptions.length > 0 && (
                <div className="flex flex-col gap-1">
                  <Label htmlFor={`ext-user-${draft.localKey}`} className="text-[11.5px] text-muted-foreground">
                    目标用户（用户名 → 落地端口）
                  </Label>
                  <Select
                    id={`ext-user-${draft.localKey}`}
                    value={draft.userId ? String(draft.userId) : ''}
                    onChange={(v) => {
                      const uid = Number(v)
                      const picked = userPorts.find((u) => u.userId === uid)
                      onUpdate({
                        userId: uid || null,
                        userName: picked?.userName ?? '',
                        userPort: picked?.port ?? 0,
                        userPortUnassigned: false,
                      })
                    }}
                    options={userOptions}
                    placeholder="请选择用户"
                    searchable
                    searchPlaceholder="搜索用户名或端口…"
                    className="w-full"
                  />
                </div>
              )}

              {draft.scope === 'range' && (
                <p
                  className={cn(
                    'tabular-mono text-[11.5px]',
                    portRangeOverflow ? 'text-destructive' : 'text-muted-foreground',
                  )}
                >
                  {validPort
                    ? portRangeOverflow
                      ? `外部端口段 ${parsedPort}-${portRangeEnd} 超出 65535 上限（需要连续 ${effectiveSpan} 个端口）`
                      : `对应外部端口段：${formatPortDisplay(parsedPort, effectiveSpan)}（共 ${effectiveSpan} 个连续端口）`
                    : `整段转发需连续 ${effectiveSpan} 个外部端口`}
                </p>
              )}
            </div>
          )}

          {/* Row 2: Enabled Switch + Remark on one line */}
          <div className="flex flex-wrap items-center gap-2.5">
            <label
              htmlFor={`ext-en-${draft.localKey}`}
              className="inline-flex h-8 shrink-0 items-center gap-2 rounded-[6px] border border-border bg-muted/40 px-2.5 text-[12px] text-foreground cursor-pointer select-none"
            >
              <Switch
                id={`ext-en-${draft.localKey}`}
                checked={draft.enabled}
                onChange={(v) => onUpdate({ enabled: v })}
              />
              <span>启用</span>
            </label>
            <Input
              id={`ext-remark-${draft.localKey}`}
              className="min-w-[160px] flex-1"
              placeholder="备注（可选，用途或机房说明）"
              value={draft.remark}
              maxLength={256}
              onChange={(e) => onUpdate({ remark: e.target.value })}
            />
          </div>

          {/* Collapsible Source IPs & Forward Command */}
          <div className="flex flex-col gap-1.5">
            <details
              open={Boolean(draft.sourceIPs.trim())}
              className="rounded-[6px] border border-border bg-muted/30 px-2.5 py-1.5"
            >
              <summary className="cursor-pointer list-none text-[12px] font-medium text-foreground-secondary">
                转发源 IP（可选，用于排除在线 IP 限制与防误封） ▾
              </summary>
              <div className="mt-1.5 flex flex-col gap-1 border-t border-border pt-1.5">
                <span className="text-[11px] text-muted-foreground">
                  外部地址为 IP 时已自动计入；出口 IP 不同或填写域名时可补充，逗号或换行分隔。
                </span>
                <Input
                  id={`ext-srcips-${draft.localKey}`}
                  className="tabular-mono"
                  placeholder="例如：203.0.113.6, 2001:db8::5"
                  value={draft.sourceIPs}
                  onChange={(e) => onUpdate({ sourceIPs: e.target.value })}
                />
              </div>
            </details>

            <details className="rounded-[6px] border border-border bg-muted/30 px-2.5 py-1.5">
              <summary className="flex cursor-pointer list-none items-center justify-between text-[12px] font-medium text-foreground-secondary">
                <span className="inline-flex items-center gap-1.5">
                  <Terminal className="size-3.5 text-muted-foreground" />
                  访问路径与转发命令（nftables）
                </span>
                <span className="text-[11px] text-muted-foreground">▾</span>
              </summary>
              <div className="mt-1.5 flex flex-col gap-2 border-t border-border pt-2">
                <div className="rounded-[5px] border border-border bg-card px-2 py-1.5 text-[11.5px] text-foreground-secondary">
                  <div className="text-[11px] text-muted-foreground">访问路径预览</div>
                  <div className="mt-0.5 break-all tabular-mono text-foreground">{previewPath}</div>
                </div>
                {nftInfo.addressHint && (
                  <p className="text-[11.5px] text-warning">{nftInfo.addressHint}</p>
                )}
                {nftInfo.publicPortNote && (
                  <p className="text-[11.5px] text-muted-foreground">{nftInfo.publicPortNote}</p>
                )}
                <div className="flex items-center justify-end">
                  <Button type="button" size="xs" variant="outline" onClick={() => void handleCopyCmd()}>
                    {copiedCmd ? <Check className="size-3" /> : <Copy className="size-3" />}
                    {copiedCmd ? '已复制' : '复制命令'}
                  </Button>
                </div>
                <pre className="max-h-48 overflow-auto rounded-[5px] border border-border bg-card p-2 tabular-mono text-[11px] leading-relaxed text-foreground">
                  {nftInfo.script}
                </pre>
              </div>
            </details>
          </div>
        </div>
      )}
    </div>
  )
}

export function ExtEntriesInlineSection({
  drafts,
  initialized = true,
  activeCount,
  loading,
  loadError,
  onRetry,
  target,
  userPorts,
  portRangeChangedWarning,
  onAdd,
  onUpdate,
  onToggleExpand,
  onMarkDeleted,
  onUndoDelete,
}: ExtEntriesInlineSectionProps) {
  const [sectionOpen, setSectionOpen] = useState(false)
  const autoInitializedRef = useState(() => ({ done: false }))[0]

  useEffect(() => {
    if (loadError) {
      setSectionOpen(true)
      return
    }
    if (loading || !initialized) {
      autoInitializedRef.done = false
      return
    }
    if (!autoInitializedRef.done) {
      autoInitializedRef.done = true
      setSectionOpen(drafts.length > 0)
    }
  }, [loading, initialized, loadError, drafts.length, autoInitializedRef])

  useEffect(() => {
    if (drafts.some((d) => Boolean(d.error))) {
      setSectionOpen(true)
    }
  }, [drafts])

  const loadErrMsg =
    loadError instanceof ApiError
      ? loadError.message
      : loadError instanceof Error
        ? loadError.message
        : loadError
          ? '加载外部入口列表失败'
          : ''
  const addDisabled = loading || !initialized || Boolean(loadError)

  return (
    <div
      data-testid="ext-entries-inline-section"
      className="rounded-[8px] border border-border bg-muted px-3 py-2.5 sm:col-span-2"
    >
      <button
        type="button"
        data-testid="ext-entries-section-toggle"
        aria-expanded={sectionOpen}
        onClick={() => setSectionOpen((v) => !v)}
        className="flex w-full cursor-pointer items-center justify-between gap-2 text-left text-[13px] font-semibold text-foreground-secondary"
      >
        <span className="inline-flex items-center gap-1.5">
          {sectionOpen ? (
            <ChevronDown className="size-4 text-muted-foreground" />
          ) : (
            <ChevronRight className="size-4 text-muted-foreground" />
          )}
          <span>外部入口（{activeCount}）</span>
        </span>
        <span className="text-[11.5px] font-normal text-muted-foreground">
          {activeCount > 0 ? '无 Agent 外部转发入口' : '可选，点击展开添加'}
        </span>
      </button>

      {sectionOpen && (
        <div className="mt-2.5 flex flex-col gap-2 border-t border-border pt-2.5">
          {portRangeChangedWarning && activeCount > 0 && (
            <div className="flex items-center gap-1.5 rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-1.5 text-[12px] text-warning">
              <AlertTriangle className="size-3.5 shrink-0" />
              <span>端口范围已改动，用户端口变化后需要在外部服务器上重新执行对应转发命令。</span>
            </div>
          )}

          {loadErrMsg ? (
            <div
              role="alert"
              data-testid="ext-entries-load-error"
              className="flex flex-wrap items-center justify-between gap-2 rounded-[6px] border border-destructive-border bg-destructive-soft px-2.5 py-2 text-[12px] text-destructive"
            >
              <span>加载外部入口失败：{loadErrMsg}</span>
              {onRetry && (
                <Button type="button" size="xs" variant="outline" onClick={onRetry}>
                  重试
                </Button>
              )}
            </div>
          ) : loading || !initialized ? (
            <Skeleton className="h-10 w-full" />
          ) : drafts.length === 0 ? (
            <p className="text-[12px] text-muted-foreground">
              用没有安装 Agent 的外部服务器（如 nftables 转发）做入口时，可在此添加。
            </p>
          ) : (
            <div className="flex flex-col gap-2">
              {drafts.map((d) => (
                <ExtEntryDraftRow
                  key={d.localKey}
                  draft={d}
                  target={target}
                  userPorts={userPorts}
                  onUpdate={(patch) => onUpdate(d.localKey, patch)}
                  onToggleExpand={() => onToggleExpand(d.localKey)}
                  onMarkDeleted={() => onMarkDeleted(d.localKey)}
                  onUndoDelete={() => onUndoDelete(d.localKey)}
                />
              ))}
            </div>
          )}

          <div className="flex items-center">
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={addDisabled}
              data-testid="ext-entries-add-btn"
              onClick={() => {
                setSectionOpen(true)
                onAdd()
              }}
              className="h-7 px-2 text-[12.5px] font-medium text-primary-ink hover:bg-primary-soft"
            >
              <Plus className="size-3.5" />
              新增一条
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}
