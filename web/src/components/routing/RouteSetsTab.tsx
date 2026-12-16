import { useEffect, useMemo, useRef, useState } from 'react'
import { GitBranch, Plus } from 'lucide-react'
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
  type SniffingSpec,
} from '@/api/routing'
import { useNodes } from '@/api/nodes'
import { cn } from '@/lib/utils'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { type SelectOption } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { RouteRuleDialog } from './RouteRuleDialog'
import { RouteRulesCard } from './RouteRulesCard'
import { RouteSetConfigCard } from './RouteSetConfigCard'
import { RouteSetDialogs, type DiscardAction } from './RouteSetDialogs'
import { formatOutboundEgressSummary } from './outboundFormConfig'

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

  // Dialogs
  const [createOpen, setCreateOpen] = useState(false)
  const [newName, setNewName] = useState('')
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false)
  const [editingRuleIdx, setEditingRuleIdx] = useState<number | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RouteSetItem | null>(null)
  const [inUseNodeIDs, setInUseNodeIDs] = useState<number[] | null>(null)
  const [discardAction, setDiscardAction] = useState<DiscardAction>(null)
  const [streamTplOpen, setStreamTplOpen] = useState(false)
  const [streamOutboundId, setStreamOutboundId] = useState('')

  // Sync server data into draft when activeSet changes & not dirty
  const syncedSetIdRef = useRef<number | null>(null)
  const dirtyRef = useRef(false)
  dirtyRef.current = dirty

  const activeSyncKey = activeSet
    ? `${activeSet.id}:${activeSet.updated_at}:${activeSet.rules.length}`
    : ''
  useEffect(() => {
    if (!activeSet) {
      syncedSetIdRef.current = null
      return
    }
    // 同方案后台刷新且存在未保存草稿时，不覆盖当前草稿
    if (syncedSetIdRef.current === activeSet.id && dirtyRef.current) {
      return
    }
    syncedSetIdRef.current = activeSet.id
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

  // 统一接入全局未保存修改守卫（拦截刷新、站内跳转与标签切换）
  useUnsavedGuard(dirty)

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
    for (const o of outbounds) {
      const egress = formatOutboundEgressSummary(o)
      m.set(o.tag, egress ? `${o.name} (${o.tag} · ${egress})` : `${o.name} (${o.tag})`)
    }
    return m
  }, [outbounds])

  const outboundOptions: SelectOption[] = useMemo(
    () => [
      { value: 'direct', label: 'direct（直连）' },
      { value: 'block', label: 'block（屏蔽）' },
      ...outbounds.map((o) => {
        const egress = formatOutboundEgressSummary(o)
        return {
          value: o.tag,
          label: egress ? `${o.name} (${o.tag} · ${egress})` : `${o.name} (${o.tag})`,
          badge: o.node_id ? '单服务器' : '全局',
        }
      }),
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
      const nName = nodeNameMap.get(w.node_id) ?? `服务器 #${w.node_id}`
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
          ? `已保存方案并热下发至 ${boundNodes.length} 台绑定服务器`
          : '已保存路由方案（当前尚未绑定服务器）',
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
                  {rs.rules?.length ?? 0} 规则 · {count} 服务器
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
              description="创建路由方案后，可配置分流规则、套用预设模板，并在服务器详情页将方案绑定到服务器。"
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
          <RouteSetConfigCard
            activeSet={activeSet}
            dirty={dirty}
            boundNodesCount={boundNodes.length}
            draftName={draftName}
            draftDefaultOut={draftDefaultOut}
            draftDomainStrategy={draftDomainStrategy}
            draftSniffing={draftSniffing}
            outboundOptions={outboundOptions}
            warningsByRule={warningsByRule}
            hasOutbounds={outbounds.length > 0}
            saving={updateRouteSet.isPending}
            applyingTemplate={applyTemplate.isPending}
            onNameChange={(v) => {
              setDraftName(v)
              setDirty(true)
            }}
            onDefaultOutChange={(v) => {
              setDraftDefaultOut(v)
              setDirty(true)
            }}
            onDomainStrategyChange={(v) => {
              setDraftDomainStrategy(v)
              setDirty(true)
            }}
            onSniffingChange={(v) => {
              setDraftSniffing(v)
              setDirty(true)
            }}
            onSave={() => void handleSave()}
            onDelete={() => setDeleteTarget(activeSet)}
            onApplyTemplate={(tpl) => void handleApplyTemplate(tpl)}
            onOpenStreamTemplate={() => {
              setStreamOutboundId(outbounds[0] ? String(outbounds[0].id) : '')
              setStreamTplOpen(true)
            }}
          />

          <RouteRulesCard
            draftRules={draftRules}
            draftDefaultOut={draftDefaultOut}
            outboundNameMap={outboundNameMap}
            ruleHitMap={ruleHitMap}
            warningsByRule={warningsByRule}
            onAddRule={() => {
              setEditingRuleIdx(null)
              setRuleDialogOpen(true)
            }}
            onEditRule={(idx) => {
              setEditingRuleIdx(idx)
              setRuleDialogOpen(true)
            }}
            onMoveRule={moveRule}
            onToggleRule={toggleRuleEnabled}
            onRemoveRule={removeRule}
          />
        </div>
      )}

      {/* Rule Add/Edit Dialog */}
      <RouteRuleDialog
        open={ruleDialogOpen}
        onOpenChange={setRuleDialogOpen}
        initial={editingRuleIdx !== null ? draftRules[editingRuleIdx] ?? null : null}
        outbounds={outbounds}
        onSave={handleSaveRuleDraft}
      />

      <RouteSetDialogs
        createOpen={createOpen}
        onCreateOpenChange={setCreateOpen}
        newName={newName}
        onNewNameChange={setNewName}
        creating={createRouteSet.isPending}
        onCreateSubmit={(e) => void handleCreateSet(e)}
        streamTplOpen={streamTplOpen}
        onStreamTplOpenChange={setStreamTplOpen}
        streamOutboundId={streamOutboundId}
        onStreamOutboundIdChange={setStreamOutboundId}
        outbounds={outbounds}
        applyingTemplate={applyTemplate.isPending}
        onApplyStreamTemplate={() =>
          void handleApplyTemplate('streaming_warp', Number(streamOutboundId))
        }
        discardAction={discardAction}
        onDiscardClose={() => setDiscardAction(null)}
        onDiscardConfirm={() => {
          const act = discardAction
          setDiscardAction(null)
          if (!act) return
          if (act.kind === 'select') {
            setSelectedId(act.id)
          } else {
            dirtyRef.current = false
            setDirty(false)
            void executeApplyTemplate(act.tpl, act.outboundId)
          }
        }}
        deleteTarget={deleteTarget}
        onDeleteClose={() => setDeleteTarget(null)}
        deleting={deleteRouteSet.isPending}
        onDeleteConfirm={() => void handleDeleteSet()}
        inUseNodeIDs={inUseNodeIDs}
        onInUseClose={() => setInUseNodeIDs(null)}
        nodeNameMap={nodeNameMap}
      />
    </div>
  )
}
