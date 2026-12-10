import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Ban,
  GitBranch,
  GripVertical,
  Loader2,
  Pencil,
  Plus,
  Save,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  RouteSetInUseError,
  formatRoutingError,
  useApplyRouteTemplate,
  useCreateRouteSet,
  useDeleteRouteSet,
  useOutbounds,
  useRouteSet,
  useRouteSets,
  useUpdateRouteSet,
  type RouteRuleDraft,
  type RouteRuleItem,
  type RouteSetItem,
  type RouteTemplateName,
  type RuleConditions,
  type SniffingSpec,
} from '@/api/routing'
import { useNodes } from '@/api/nodes'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { RouteRuleDialog } from './RouteRuleDialog'

function summarizeConditions(c: RuleConditions): string[] {
  const parts: string[] = []
  if (c.geosite?.length) parts.push(`geosite:${c.geosite.join(',')}`)
  if (c.geoip?.length) parts.push(`geoip:${c.geoip.join(',')}`)
  if (c.domain_suffix?.length) parts.push(`suffix:${c.domain_suffix.slice(0, 3).join(',')}${c.domain_suffix.length > 3 ? '…' : ''}`)
  if (c.domain_full?.length) parts.push(`full:${c.domain_full.slice(0, 2).join(',')}${c.domain_full.length > 2 ? '…' : ''}`)
  if (c.domain_keyword?.length) parts.push(`kw:${c.domain_keyword.join(',')}`)
  if (c.domain_regexp?.length) parts.push(`re:${c.domain_regexp.length}条`)
  if (c.ip_cidr?.length) parts.push(`ip:${c.ip_cidr.slice(0, 2).join(',')}${c.ip_cidr.length > 2 ? ` (+${c.ip_cidr.length - 2})` : ''}`)
  if (c.ports) parts.push(`port:${c.ports}`)
  if (c.network) parts.push(`net:${c.network}`)
  if (c.protocols?.length) parts.push(`proto:${c.protocols.join(',')}`)
  return parts
}

function toDraft(r: RouteRuleItem): RouteRuleDraft {
  return {
    id: r.id,
    enabled: r.enabled,
    outbound: r.outbound,
    conditions: r.conditions ?? {},
    remark: r.remark ?? '',
  }
}

export function RouteSetsTab() {
  const routeSetsQ = useRouteSets()
  const outboundsQ = useOutbounds()
  const { data: nodes = [] } = useNodes()

  const createRouteSet = useCreateRouteSet()
  const updateRouteSet = useUpdateRouteSet()
  const deleteRouteSet = useDeleteRouteSet()
  const applyTemplate = useApplyRouteTemplate()

  const routeSets = useMemo(() => routeSetsQ.data ?? [], [routeSetsQ.data])
  const outbounds = useMemo(() => outboundsQ.data ?? [], [outboundsQ.data])

  const [selectedId, setSelectedId] = useState<number | null>(null)
  const activeId = useMemo(() => {
    if (selectedId && routeSets.some((rs) => rs.id === selectedId)) return selectedId
    return routeSets[0]?.id ?? null
  }, [selectedId, routeSets])

  const detailQ = useRouteSet(activeId)
  const activeSet: RouteSetItem | null =
    detailQ.data ?? routeSets.find((rs) => rs.id === activeId) ?? null

  // Local draft state
  const [draftName, setDraftName] = useState('')
  const [draftDefaultOut, setDraftDefaultOut] = useState('direct')
  const [draftDomainStrategy, setDraftDomainStrategy] = useState('AsIs')
  const [draftSniffing, setDraftSniffing] = useState<SniffingSpec>({
    enabled: true,
    override: false,
    timeout_ms: 300,
  })
  const [draftRules, setDraftRules] = useState<RouteRuleDraft[]>([])
  const [dirty, setDirty] = useState(false)
  const [dragIndex, setDragIndex] = useState<number | null>(null)

  // Dialogs
  const [createOpen, setCreateOpen] = useState(false)
  const [newName, setNewName] = useState('')
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false)
  const [editingRuleIdx, setEditingRuleIdx] = useState<number | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RouteSetItem | null>(null)
  const [inUseNodeIDs, setInUseNodeIDs] = useState<number[] | null>(null)
  const [discardAction, setDiscardAction] = useState<
    | { kind: 'select'; id: number }
    | { kind: 'template'; tpl: RouteTemplateName; outboundId?: number }
    | null
  >(null)
  const [streamTplOpen, setStreamTplOpen] = useState(false)
  const [streamOutboundId, setStreamOutboundId] = useState('')

  // Sync server data into draft when activeSet changes & not dirty
  const activeSyncKey = activeSet
    ? `${activeSet.id}:${activeSet.updated_at}:${activeSet.rules.length}`
    : ''
  useEffect(() => {
    if (!activeSet) return
    setDraftName(activeSet.name)
    setDraftDefaultOut(activeSet.default_outbound || 'direct')
    setDraftDomainStrategy(activeSet.domain_strategy || 'AsIs')
    setDraftSniffing(
      activeSet.sniffing ?? { enabled: true, override: false, timeout_ms: 300 },
    )
    setDraftRules((activeSet.rules ?? []).map(toDraft))
    setDirty(false)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeSyncKey])

  // Warn before browser unload when unsaved changes exist
  useEffect(() => {
    if (!dirty) return
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      e.returnValue = ''
    }
    window.addEventListener('beforeunload', handler)
    return () => window.removeEventListener('beforeunload', handler)
  }, [dirty])

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const boundNodesBySet = useMemo(() => {
    const m = new Map<number, typeof nodes>()
    for (const n of nodes) {
      if (n.route_set_id) {
        const arr = m.get(n.route_set_id) ?? []
        arr.push(n)
        m.set(n.route_set_id, arr)
      }
    }
    return m
  }, [nodes])

  const outboundNameMap = useMemo(() => {
    const m = new Map<string, string>()
    m.set('direct', 'direct（直连）')
    m.set('block', 'block（屏蔽）')
    for (const o of outbounds) m.set(o.tag, `${o.name} (${o.tag})`)
    return m
  }, [outbounds])

  const outboundOptions: SelectOption[] = useMemo(
    () => [
      { value: 'direct', label: 'direct（直连）' },
      { value: 'block', label: 'block（屏蔽）' },
      ...outbounds.map((o) => ({
        value: o.tag,
        label: `${o.name} (${o.tag})`,
        badge: o.node_id ? '单节点' : '全局',
      })),
    ],
    [outbounds],
  )

  const ruleHitMap = useMemo(() => {
    const m = new Map<number, number>()
    for (const r of activeSet?.rules ?? []) m.set(r.id, r.hit_count)
    return m
  }, [activeSet?.rules])

  const warningsByRule = useMemo(() => {
    const m = new Map<number, string[]>()
    for (const w of activeSet?.warnings ?? []) {
      const nName = nodeNameMap.get(w.node_id) ?? `节点 #${w.node_id}`
      const arr = m.get(w.rule_id) ?? []
      arr.push(nName)
      m.set(w.rule_id, arr)
    }
    return m
  }, [activeSet?.warnings, nodeNameMap])

  const boundNodes = activeSet ? boundNodesBySet.get(activeSet.id) ?? [] : []

  const selectRouteSet = (id: number) => {
    if (dirty) {
      setDiscardAction({ kind: 'select', id })
      return
    }
    setSelectedId(id)
  }

  const handleCreateSet = async (e: React.FormEvent) => {
    e.preventDefault()
    const trimmed = newName.trim()
    if (!trimmed) return
    try {
      const created = await createRouteSet.mutateAsync({
        name: trimmed,
        default_outbound: 'direct',
        domain_strategy: 'AsIs',
        sniffing: { enabled: true, override: false, timeout_ms: 300 },
        rules: [],
      })
      toast.success(`已创建路由方案「${created.name}」`)
      setCreateOpen(false)
      setNewName('')
      setSelectedId(created.id)
    } catch (err) {
      toast.error(formatRoutingError(err))
    }
  }

  const handleSave = async () => {
    if (!activeSet) return
    try {
      await updateRouteSet.mutateAsync({
        id: activeSet.id,
        body: {
          name: draftName.trim() || activeSet.name,
          default_outbound: draftDefaultOut,
          domain_strategy: draftDomainStrategy,
          sniffing: draftSniffing,
          rules: draftRules,
        },
      })
      setDirty(false)
      toast.success(
        boundNodes.length > 0
          ? `已保存方案并热下发至 ${boundNodes.length} 个绑定节点`
          : '已保存路由方案（当前尚未绑定节点）',
      )
    } catch (err) {
      toast.error(formatRoutingError(err))
    }
  }

  const handleDeleteSet = async () => {
    if (!deleteTarget) return
    const target = deleteTarget
    try {
      await deleteRouteSet.mutateAsync(target.id)
      toast.success(`已删除路由方案「${target.name}」`)
      setDeleteTarget(null)
      if (selectedId === target.id) setSelectedId(null)
    } catch (err) {
      setDeleteTarget(null)
      if (err instanceof RouteSetInUseError) {
        setInUseNodeIDs(err.nodeIDs)
      } else {
        toast.error(formatRoutingError(err))
      }
    }
  }

  const executeApplyTemplate = async (tpl: RouteTemplateName, outboundId?: number) => {
    if (!activeSet) return
    const tplLabels: Record<RouteTemplateName, string> = {
      block_private: '屏蔽私有地址',
      block_bt: '屏蔽 BitTorrent',
      block_cn: '屏蔽回国流量',
      streaming_warp: '流媒体 / AI 解锁',
    }
    try {
      await applyTemplate.mutateAsync({
        id: activeSet.id,
        name: tpl,
        outbound_id: outboundId,
      })
      toast.success(`已追加预设模板：${tplLabels[tpl]}`, { id: 'route-template-applied' })
      setStreamTplOpen(false)
    } catch (err) {
      toast.error(formatRoutingError(err), { id: 'route-template-applied' })
    }
  }

  const handleApplyTemplate = async (tpl: RouteTemplateName, outboundId?: number) => {
    if (!activeSet) return
    if (dirty) {
      setDiscardAction({ kind: 'template', tpl, outboundId })
      return
    }
    await executeApplyTemplate(tpl, outboundId)
  }

  const moveRule = (from: number, to: number) => {
    if (to < 0 || to >= draftRules.length || from === to) return
    setDraftRules((prev) => {
      const next = [...prev]
      const [item] = next.splice(from, 1)
      next.splice(to, 0, item)
      return next
    })
    setDirty(true)
  }

  const toggleRuleEnabled = (idx: number) => {
    setDraftRules((prev) =>
      prev.map((r, i) => (i === idx ? { ...r, enabled: !r.enabled } : r)),
    )
    setDirty(true)
  }

  const removeRule = (idx: number) => {
    setDraftRules((prev) => prev.filter((_, i) => i !== idx))
    setDirty(true)
  }

  const handleSaveRuleDraft = (draft: RouteRuleDraft) => {
    if (editingRuleIdx === null) {
      setDraftRules((prev) => [...prev, draft])
    } else {
      setDraftRules((prev) => prev.map((r, i) => (i === editingRuleIdx ? draft : r)))
    }
    setDirty(true)
  }

  if (routeSetsQ.isLoading && routeSets.length === 0) {
    return (
      <Card>
        <CardContent className="flex flex-col gap-3">
          <Skeleton className="h-10 w-64" />
          <Skeleton className="h-48 w-full" />
        </CardContent>
      </Card>
    )
  }

  if (routeSetsQ.isError) {
    return (
      <ErrorState
        title="加载路由方案失败"
        message={formatRoutingError(routeSetsQ.error)}
        onRetry={() => void routeSetsQ.refetch()}
      />
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {routeSets.map((rs) => {
            const count = boundNodesBySet.get(rs.id)?.length ?? 0
            const selected = rs.id === activeSet?.id
            return (
              <button
                key={rs.id}
                type="button"
                onClick={() => selectRouteSet(rs.id)}
                className={cn(
                  'inline-flex items-center gap-2 rounded-[8px] border px-3 py-1.5 text-[13px] font-medium transition-colors cursor-pointer',
                  selected
                    ? 'border-primary bg-primary-soft text-primary-ink'
                    : 'border-border bg-card text-foreground hover:bg-accent',
                )}
              >
                <GitBranch className="size-3.5" />
                <span>{rs.name}</span>
                <span className="tabular-mono text-[11px] text-muted-foreground">
                  {rs.rules?.length ?? 0} 规则 · {count} 节点
                </span>
              </button>
            )
          })}
        </div>
        <Button variant="default" onClick={() => setCreateOpen(true)}>
          <Plus />
          新建路由方案
        </Button>
      </div>

      {!activeSet ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<GitBranch />}
              title="还没有路由方案"
              description="创建路由方案后，可配置分流规则、套用预设模板，并在节点详情页将方案绑定到节点。"
              action={
                <Button variant="default" onClick={() => setCreateOpen(true)}>
                  <Plus />
                  新建第一个路由方案
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <div className="flex flex-col gap-4">
          {/* Scheme Header & Settings */}
          <Card>
            <CardHeader>
              <div>
                <CardTitle className="flex flex-wrap items-center gap-2">
                  <span>{activeSet.name}</span>
                  {dirty ? <Badge variant="warning">有未保存修改</Badge> : null}
                  <Badge variant="default">{boundNodes.length} 个绑定节点</Badge>
                </CardTitle>
                <CardDescription>
                  规则按从上到下顺序匹配；编辑暂存在本地，点击「保存并热下发」统一同步至所有绑定节点
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="destructive-outline"
                  size="sm"
                  onClick={() => setDeleteTarget(activeSet)}
                >
                  <Trash2 />
                  删除方案
                </Button>
                <Button
                  variant="default"
                  size="sm"
                  disabled={!dirty || updateRouteSet.isPending}
                  onClick={() => void handleSave()}
                >
                  {updateRouteSet.isPending ? <Loader2 className="animate-spin" /> : <Save />}
                  保存并热下发
                </Button>
              </div>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="rs-name">方案名称</Label>
                  <Input
                    id="rs-name"
                    value={draftName}
                    onChange={(e) => {
                      setDraftName(e.target.value)
                      setDirty(true)
                    }}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label>默认出站（未命中规则时）</Label>
                  <Select
                    value={draftDefaultOut}
                    onChange={(v) => {
                      setDraftDefaultOut(v)
                      setDirty(true)
                    }}
                    options={outboundOptions}
                  />
                  {warningsByRule.has(0) && (
                    <div className="flex items-center gap-1 text-[11.5px] text-warning">
                      <AlertTriangle className="size-3 shrink-0" />
                      在 {warningsByRule.get(0)!.join('、')} 上不可用，已跳过
                    </div>
                  )}
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label>域名匹配策略</Label>
                  <Select
                    value={draftDomainStrategy}
                    onChange={(v) => {
                      setDraftDomainStrategy(v)
                      setDirty(true)
                    }}
                    options={[
                      { value: 'AsIs', label: 'AsIs（仅按域名匹配）' },
                      { value: 'IPIfNonMatch', label: 'IPIfNonMatch（未命中域名时解析 IP）' },
                      { value: 'IPOnDemand', label: 'IPOnDemand（按需解析 IP）' },
                    ]}
                  />
                </div>
              </div>

              {/* Sniffing Settings */}
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/30 px-3.5 py-2.5 text-[12.5px]">
                <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                  <input
                    type="checkbox"
                    checked={draftSniffing.enabled}
                    onChange={(e) => {
                      setDraftSniffing({ ...draftSniffing, enabled: e.target.checked })
                      setDirty(true)
                    }}
                    className="size-4 accent-primary"
                  />
                  <span>启用流量嗅探（Sniffing）</span>
                </label>
                {draftSniffing.enabled && (
                  <div className="flex flex-wrap items-center gap-4 text-muted-foreground">
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(draftSniffing.override)}
                        onChange={(e) => {
                          setDraftSniffing({ ...draftSniffing, override: e.target.checked })
                          setDirty(true)
                        }}
                        className="size-3.5 accent-primary"
                      />
                      <span>用嗅探域名覆盖实际拨号目标（override）</span>
                    </label>
                    <label className="inline-flex items-center gap-1.5">
                      <span>首包超时 (ms)</span>
                      <Input
                        type="number"
                        min={50}
                        max={5000}
                        className="tabular-mono h-7 w-[84px] px-2 text-[12px]"
                        value={draftSniffing.timeout_ms ?? 300}
                        onChange={(e) => {
                          const v = Number(e.target.value)
                          setDraftSniffing({
                            ...draftSniffing,
                            timeout_ms: Number.isFinite(v) && v > 0 ? v : 300,
                          })
                          setDirty(true)
                        }}
                      />
                    </label>
                  </div>
                )}
              </div>

              {/* Quick Templates */}
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[12px] font-medium text-muted-foreground">快速套用模板：</span>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={applyTemplate.isPending}
                  onClick={() => void handleApplyTemplate('block_private')}
                >
                  <ShieldAlert className="size-3.5 text-warning" />
                  屏蔽私有地址
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={applyTemplate.isPending}
                  onClick={() => void handleApplyTemplate('block_bt')}
                >
                  <Ban className="size-3.5 text-destructive" />
                  屏蔽 BitTorrent
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={applyTemplate.isPending}
                  onClick={() => void handleApplyTemplate('block_cn')}
                >
                  <Ban className="size-3.5 text-muted-foreground" />
                  屏蔽回国流量
                </Button>
                <Button
                  variant="outline"
                  size="xs"
                  disabled={applyTemplate.isPending || outbounds.length === 0}
                  title={outbounds.length === 0 ? '请先在出站管理中创建一个出口' : undefined}
                  onClick={() => {
                    setStreamOutboundId(outbounds[0] ? String(outbounds[0].id) : '')
                    setStreamTplOpen(true)
                  }}
                >
                  <Sparkles className="size-3.5 text-primary-ink" />
                  流媒体 / AI 解锁
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Rules List */}
          <Card>
            <CardHeader>
              <div>
                <CardTitle>分流规则（{draftRules.length}）</CardTitle>
                <CardDescription>拖拽左侧手柄或悬停使用上移/下移按钮调整优先级</CardDescription>
              </div>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setEditingRuleIdx(null)
                  setRuleDialogOpen(true)
                }}
              >
                <Plus />
                添加规则
              </Button>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              {draftRules.length === 0 ? (
                <div className="py-8 text-center text-[13px] text-muted-foreground">
                  暂无分流规则，所有流量将走默认出站「{outboundNameMap.get(draftDefaultOut) ?? draftDefaultOut}」。可点击上方模板或「添加规则」。
                </div>
              ) : (
                draftRules.map((rule, idx) => {
                  const condParts = summarizeConditions(rule.conditions)
                  const hits = rule.id ? ruleHitMap.get(rule.id) ?? 0 : 0
                  const warnNodes = rule.id ? warningsByRule.get(rule.id) : undefined
                  return (
                    <div
                      key={`${rule.id ?? 'new'}-${idx}`}
                      draggable
                      onDragStart={() => setDragIndex(idx)}
                      onDragOver={(e) => e.preventDefault()}
                      onDrop={() => {
                        if (dragIndex !== null) moveRule(dragIndex, idx)
                        setDragIndex(null)
                      }}
                      className={cn(
                        'group flex flex-col gap-2 rounded-[9px] border border-border bg-card p-3 transition-colors sm:flex-row sm:items-center sm:justify-between',
                        !rule.enabled && 'opacity-55 bg-muted/40',
                      )}
                    >
                      <div className="flex items-start gap-2.5 min-w-0">
                        <span
                          className="mt-0.5 cursor-grab text-muted-subtle hover:text-foreground"
                          title="拖拽排序"
                        >
                          <GripVertical className="size-4" />
                        </span>
                        <span className="tabular-mono mt-0.5 text-[11.5px] font-semibold text-muted-foreground">
                          #{idx + 1}
                        </span>
                        <div className="flex flex-col gap-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge
                              variant={
                                rule.outbound === 'block'
                                  ? 'destructive'
                                  : rule.outbound === 'direct'
                                    ? 'success'
                                    : 'teal'
                              }
                            >
                              {outboundNameMap.get(rule.outbound) ?? rule.outbound}
                            </Badge>
                            {rule.remark ? (
                              <span className="text-[13px] font-medium text-foreground">
                                {rule.remark}
                              </span>
                            ) : null}
                            {hits > 0 ? (
                              <span className="tabular-mono text-[11px] text-muted-foreground">
                                命中 {hits.toLocaleString()} 次
                              </span>
                            ) : null}
                          </div>
                          <div className="flex flex-wrap gap-1">
                            {condParts.map((p, pi) => (
                              <span
                                key={pi}
                                className="tabular-mono rounded border border-border bg-muted/60 px-1.5 py-0.5 text-[11px] text-foreground-secondary"
                              >
                                {p}
                              </span>
                            ))}
                          </div>
                          {warnNodes && warnNodes.length > 0 && (
                            <div className="flex items-center gap-1.5 text-[12px] text-warning">
                              <AlertTriangle className="size-3.5 shrink-0" />
                              <span>在 {warnNodes.join('、')} 上不可用，已跳过</span>
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center justify-end gap-1.5 shrink-0">
                        <div className="flex items-center gap-0.5 opacity-35 transition-opacity group-hover:opacity-100 focus-within:opacity-100">
                          <Button
                            variant="ghost"
                            size="xs"
                            disabled={idx === 0}
                            aria-label="上移规则"
                            onClick={() => moveRule(idx, idx - 1)}
                          >
                            <ArrowUp className="size-3.5" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            disabled={idx === draftRules.length - 1}
                            aria-label="下移规则"
                            onClick={() => moveRule(idx, idx + 1)}
                          >
                            <ArrowDown className="size-3.5" />
                          </Button>
                        </div>
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => toggleRuleEnabled(idx)}
                        >
                          {rule.enabled ? '已启用' : '已停用'}
                        </Button>
                        <Button
                          variant="outline"
                          size="xs"
                          aria-label="编辑规则"
                          onClick={() => {
                            setEditingRuleIdx(idx)
                            setRuleDialogOpen(true)
                          }}
                        >
                          <Pencil className="size-3" />
                        </Button>
                        <Button
                          variant="destructive-outline"
                          size="xs"
                          aria-label="删除规则"
                          onClick={() => removeRule(idx)}
                        >
                          <Trash2 className="size-3" />
                        </Button>
                      </div>
                    </div>
                  )
                })
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* Create Route Set Dialog */}
      <Dialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        title="新建路由方案"
        description="创建后可在方案内编排分流规则，并绑定到一个或多个节点"
        footer={
          <>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button
              variant="default"
              type="submit"
              form="create-rs-form"
              disabled={!newName.trim() || createRouteSet.isPending}
            >
              {createRouteSet.isPending ? <Loader2 className="animate-spin" /> : null}
              创建
            </Button>
          </>
        }
      >
        <form id="create-rs-form" onSubmit={(e) => void handleCreateSet(e)} className="flex flex-col gap-2">
          <Label htmlFor="new-rs-name">方案名称</Label>
          <Input
            id="new-rs-name"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="例如：默认流媒体解锁方案"
            autoFocus
          />
        </form>
      </Dialog>

      {/* Rule Add/Edit Dialog */}
      <RouteRuleDialog
        open={ruleDialogOpen}
        onOpenChange={setRuleDialogOpen}
        initial={editingRuleIdx !== null ? draftRules[editingRuleIdx] ?? null : null}
        outbounds={outbounds}
        onSave={handleSaveRuleDraft}
      />

      {/* Streaming/AI Template Dialog */}
      <Dialog
        open={streamTplOpen}
        onOpenChange={setStreamTplOpen}
        title="套用模板：流媒体与 AI 解锁"
        description="将追加一条 geosite:netflix, disney, openai, anthropic, google-gemini 规则并指向所选出站"
        footer={
          <>
            <Button variant="outline" onClick={() => setStreamTplOpen(false)}>
              取消
            </Button>
            <Button
              variant="default"
              disabled={!streamOutboundId || applyTemplate.isPending}
              onClick={() => void handleApplyTemplate('streaming_warp', Number(streamOutboundId))}
            >
              {applyTemplate.isPending ? <Loader2 className="animate-spin" /> : null}
              追加规则
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-2">
          <Label>选择解锁出站</Label>
          <Select
            value={streamOutboundId}
            onChange={setStreamOutboundId}
            options={outbounds.map((o) => ({
              value: String(o.id),
              label: `${o.name} (${o.tag})`,
              badge: o.node_id ? '单节点' : '全局',
            }))}
            placeholder="选择出站"
          />
        </div>
      </Dialog>

      {/* Unsaved Changes Confirm */}
      <ConfirmDialog
        open={Boolean(discardAction)}
        onOpenChange={(o) => {
          if (!o) setDiscardAction(null)
        }}
        title={discardAction?.kind === 'template' ? '确认套用预设模板' : '放弃未保存的修改'}
        description={
          discardAction?.kind === 'template'
            ? '套用预设模板会直接追加规则到服务端，请先保存当前未保存修改，或确认继续？'
            : '当前路由方案有未保存的修改，切换将放弃这些修改，是否继续？'
        }
        confirmLabel="继续"
        destructive={discardAction?.kind === 'select'}
        loading={applyTemplate.isPending}
        onConfirm={() => {
          const act = discardAction
          setDiscardAction(null)
          if (!act) return
          if (act.kind === 'select') {
            setSelectedId(act.id)
          } else {
            void executeApplyTemplate(act.tpl, act.outboundId)
          }
        }}
      />

      {/* Delete Confirm */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => {
          if (!o) setDeleteTarget(null)
        }}
        title="删除路由方案"
        description={`确定删除路由方案「${deleteTarget?.name ?? ''}」及其全部规则吗？此操作不可撤销。`}
        confirmLabel="确认删除"
        loading={deleteRouteSet.isPending}
        onConfirm={() => void handleDeleteSet()}
      />

      {/* 409 route_set_in_use Dialog */}
      <Dialog
        open={Boolean(inUseNodeIDs)}
        onOpenChange={(o) => {
          if (!o) setInUseNodeIDs(null)
        }}
        title="无法删除路由方案：正被节点使用"
        description="请先在对应节点详情页解除路由方案绑定，然后再删除该方案。"
        footer={
          <Button variant="default" onClick={() => setInUseNodeIDs(null)}>
            知道了
          </Button>
        }
      >
        <div className="flex flex-wrap gap-2">
          {(inUseNodeIDs ?? []).map((nid) => (
            <Badge key={nid} variant="warning">
              {nodeNameMap.get(nid) ?? `节点 #${nid}`}
            </Badge>
          ))}
        </div>
      </Dialog>
    </div>
  )
}
