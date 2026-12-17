import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { toast } from 'sonner'
import {
  useCreatePlan,
  useUpdatePlan,
  type Plan,
  type PlanCountMode,
  type PlanPeriodKind,
} from '@/api/plans'
import { useSubNodes, type SubNode } from '@/api/subNodes'
import { ApiError } from '@/api/http'
import { isValidDisplayName } from '@/lib/displayName'
import { COUNT_MODE_LABELS, GIB, PERIOD_KIND_LABELS } from '@/lib/plans'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'

export function PlanFormDialog({
  open,
  onOpenChange,
  existing,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  existing: Plan | null
}) {
  const isEdit = Boolean(existing)
  const subNodesQ = useSubNodes({}, { enabled: open })
  const createMut = useCreatePlan()
  const updateMut = useUpdatePlan(existing?.id ?? 0)

  const [name, setName] = useState('')
  const [quotaGib, setQuotaGib] = useState('100')
  const [periodKind, setPeriodKind] = useState<PlanPeriodKind>('monthly')
  const [periodDays, setPeriodDays] = useState('30')
  const [resetDay, setResetDay] = useState('0')
  const [countMode, setCountMode] = useState<PlanCountMode>('both')
  const [multiplier, setMultiplier] = useState('1')
  const [rateMbps, setRateMbps] = useState('0')
  const [maxConns, setMaxConns] = useState('0')
  const [maxOnlineIPs, setMaxOnlineIPs] = useState('0')
  const [onlineIPAction, setOnlineIPAction] = useState<'alert' | 'reject'>('alert')
  const [durationDays, setDurationDays] = useState('30')
  const [note, setNote] = useState('')
  const [selectedSubNodes, setSelectedSubNodes] = useState<number[]>([])
  const [collapsedNodes, setCollapsedNodes] = useState<Record<number, boolean>>({})
  const [errorMsg, setErrorMsg] = useState('')

  const { dirty: isDirty, rebaseline } = useModalDirty(open, {
    name,
    quotaGib,
    periodKind,
    periodDays,
    resetDay,
    countMode,
    multiplier,
    rateMbps,
    maxConns,
    maxOnlineIPs,
    onlineIPAction,
    durationDays,
    note,
    selectedSubNodes: [...selectedSubNodes].sort((a, b) => a - b),
  })
  const initKeyRef = useRef<string | null>(null)
  const existingId = existing?.id ?? null

  useEffect(() => {
    if (!open) {
      initKeyRef.current = null
      return
    }
    const key = existingId === null ? 'new' : `edit:${existingId}`
    if (initKeyRef.current === key) return
    initKeyRef.current = key
    setErrorMsg('')
    if (existing) {
      setName(existing.name)
      setQuotaGib(
        existing.quota_bytes > 0
          ? String(Number((existing.quota_bytes / GIB).toFixed(2)))
          : '0',
      )
      setPeriodKind(existing.period_kind)
      setPeriodDays(String(existing.period_days || 30))
      setResetDay(String(existing.reset_day ?? 0))
      setCountMode(existing.count_mode)
      setMultiplier(String(existing.multiplier || 1))
      setRateMbps(String(existing.rate_mbps || 0))
      setMaxConns(String(existing.max_conns || 0))
      setMaxOnlineIPs(String(existing.max_online_ips || 0))
      setOnlineIPAction(existing.online_ip_action === 'reject' ? 'reject' : 'alert')
      setDurationDays(String(existing.duration_days || 0))
      setNote(existing.note || '')
      setSelectedSubNodes(existing.sub_node_ids ?? [])
    } else {
      setName('')
      setQuotaGib('100')
      setPeriodKind('monthly')
      setPeriodDays('30')
      setResetDay('0')
      setCountMode('both')
      setMultiplier('1')
      setRateMbps('0')
      setMaxConns('0')
      setMaxOnlineIPs('0')
      setOnlineIPAction('alert')
      setDurationDays('30')
      setNote('')
      setSelectedSubNodes([])
    }
    rebaseline()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, existingId, rebaseline])

  // 按全局顺序（sort ASC, id ASC）分组：组的排列按组内最靠前节点的全局位置，组内严格保持全局顺序
  const groupedSubNodes = useMemo(() => {
    const list = subNodesQ.data ?? []
    type RankedItem = { sn: SubNode; globalRank: number }
    type NodeGroup = {
      nodeId: number
      nodeName: string
      items: RankedItem[]
      selectableIds: number[]
    }
    const nodeMap = new Map<number, NodeGroup>()
    list.forEach((sn, idx) => {
      let ng = nodeMap.get(sn.node_id)
      if (!ng) {
        ng = {
          nodeId: sn.node_id,
          nodeName: sn.node_name || `服务器 #${sn.node_id}`,
          items: [],
          selectableIds: [],
        }
        nodeMap.set(sn.node_id, ng)
      }
      ng.items.push({ sn, globalRank: idx + 1 })
      if (sn.visible) {
        ng.selectableIds.push(sn.id)
      }
    })
    return Array.from(nodeMap.values())
  }, [subNodesQ.data])

  const toggleSubNode = (sn: SubNode) => {
    if (!sn.visible) return
    setSelectedSubNodes((prev) =>
      prev.includes(sn.id) ? prev.filter((x) => x !== sn.id) : [...prev, sn.id],
    )
  }

  const uncheckHiddenSubNode = (id: number) => {
    setSelectedSubNodes((prev) => prev.filter((x) => x !== id))
  }

  const toggleBatch = (selectableIds: number[]) => {
    if (selectableIds.length === 0) return
    setSelectedSubNodes((prev) => {
      const allSelected = selectableIds.every((id) => prev.includes(id))
      if (allSelected) {
        return prev.filter((id) => !selectableIds.includes(id))
      }
      const next = new Set(prev)
      for (const id of selectableIds) next.add(id)
      return Array.from(next)
    })
  }

  const toggleCollapseNode = (nodeId: number) => {
    setCollapsedNodes((prev) => ({ ...prev, [nodeId]: !prev[nodeId] }))
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const cleanName = name.trim()
    if (!isValidDisplayName(cleanName)) {
      setErrorMsg(cleanName ? '套餐名称不能超过 64 个字符' : '请输入套餐名称')
      return
    }
    const qGib = Number(quotaGib)
    if (!Number.isFinite(qGib) || qGib < 0 || qGib > 1048576) {
      setErrorMsg('每周期额度须为 0–1048576 GiB（1 PiB）之间的数字（0 表示不限量）')
      return
    }
    const pDays = Number(periodDays)
    if (periodKind === 'days' && (!Number.isInteger(pDays) || pDays < 1 || pDays > 3650)) {
      setErrorMsg('循环天数须为 1–3650 的整数')
      return
    }
    const rDay = Number(resetDay)
    if (periodKind === 'monthly' && (!Number.isInteger(rDay) || rDay < 0 || rDay > 31)) {
      setErrorMsg('重置日须为 0（绑定日）或 1–31 的整数')
      return
    }
    const mult = Number(multiplier)
    if (!Number.isFinite(mult) || mult <= 0 || mult > 100) {
      setErrorMsg('倍率须为大于 0 且不超过 100 的数字')
      return
    }
    const rate = Number(rateMbps)
    if (!Number.isInteger(rate) || rate < 0 || rate > 100000) {
      setErrorMsg('限速须为 0–100000 Mbps 的整数（0 表示不限）')
      return
    }
    const conns = Number(maxConns)
    if (!Number.isInteger(conns) || conns < 0 || conns > 100000) {
      setErrorMsg('并发上限须为 0–100000 的整数（0 表示不限）')
      return
    }
    const maxIPs = Number(maxOnlineIPs)
    if (!Number.isInteger(maxIPs) || maxIPs < 0 || maxIPs > 100000) {
      setErrorMsg('在线 IP 上限须为 0–100000 的整数（0 表示不限）')
      return
    }
    const dur = Number(durationDays)
    if (!Number.isInteger(dur) || dur < 0 || dur > 36500) {
      setErrorMsg('默认时长须为 0–36500 天的整数（0 表示永久）')
      return
    }

    setErrorMsg('')
    const payload = {
      name: cleanName,
      quota_bytes: Math.round(qGib * GIB),
      period_kind: periodKind,
      period_days: periodKind === 'days' ? pDays : 30,
      reset_day: periodKind === 'monthly' ? rDay : 0,
      count_mode: countMode,
      multiplier: mult,
      rate_mbps: rate,
      max_conns: conns,
      max_online_ips: maxIPs,
      online_ip_action: onlineIPAction,
      duration_days: dur,
      note: note.trim(),
      sub_node_ids: selectedSubNodes,
    }

    try {
      if (isEdit) {
        await updateMut.mutateAsync(payload)
        toast.success(`套餐「${cleanName}」已更新（修改订阅节点已立即生效，额度/限速需手动同步到已有实例）`)
      } else {
        await createMut.mutateAsync(payload)
        toast.success(`套餐「${cleanName}」已创建`)
      }
      onOpenChange(false)
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '保存套餐失败'
      setErrorMsg(msg)
      toast.error(msg)
    }
  }

  const submitting = createMut.isPending || updateMut.isPending

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty}
      closeable={!submitting}
      wide
      title={isEdit ? `编辑套餐 · ${existing?.name}` : '新建套餐模板'}
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={submitting}>
            取消
          </Button>
          <Button variant="default" type="submit" form="plan-form" disabled={submitting}>
            {submitting ? '保存中…' : isEdit ? '保存' : '创建'}
          </Button>
        </>
      )}
    >
      <form
        id="plan-form"
        onSubmit={(e) => void handleSubmit(e)}
        className="grid grid-cols-1 gap-3.5 sm:grid-cols-2"
      >
        {errorMsg && (
          <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive sm:col-span-2">
            {errorMsg}
          </div>
        )}

        <div className="flex flex-col gap-1.5 sm:col-span-2">
          <Label htmlFor="plan-name">套餐名称</Label>
          <Input
            id="plan-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="例如：标准月付 100GB"
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="plan-quota">每周期流量额度（GiB，0 = 不限量）</Label>
          <Input
            id="plan-quota"
            type="number"
            step="any"
            min={0}
            className="tabular-mono"
            value={quotaGib}
            onChange={(e) => setQuotaGib(e.target.value)}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="plan-duration">默认有效时长（天，0 = 永久）</Label>
          <Input
            id="plan-duration"
            type="number"
            min={0}
            className="tabular-mono"
            value={durationDays}
            onChange={(e) => setDurationDays(e.target.value)}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label>计量周期</Label>
          <Select
            value={periodKind}
            onChange={(v) => setPeriodKind(v as PlanPeriodKind)}
            options={[
              { value: 'monthly', label: PERIOD_KIND_LABELS.monthly },
              { value: 'days', label: PERIOD_KIND_LABELS.days },
              { value: 'none', label: PERIOD_KIND_LABELS.none },
            ]}
            className="w-full"
          />
        </div>

        {periodKind === 'monthly' && (
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="plan-reset-day">每月重置日（0 = 绑定日，1–31 为自然日）</Label>
            <Input
              id="plan-reset-day"
              type="number"
              min={0}
              max={31}
              className="tabular-mono"
              value={resetDay}
              onChange={(e) => setResetDay(e.target.value)}
            />
          </div>
        )}

        {periodKind === 'days' && (
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="plan-period-days">循环天数（每 N 天重置）</Label>
            <Input
              id="plan-period-days"
              type="number"
              min={1}
              max={3650}
              className="tabular-mono"
              value={periodDays}
              onChange={(e) => setPeriodDays(e.target.value)}
            />
          </div>
        )}

        {periodKind === 'none' && <div className="hidden sm:block" />}

        <div className="flex flex-col gap-1.5">
          <Label>计量方式</Label>
          <Select
            value={countMode}
            onChange={(v) => setCountMode(v as PlanCountMode)}
            options={[
              { value: 'both', label: COUNT_MODE_LABELS.both },
              { value: 'down', label: COUNT_MODE_LABELS.down },
              { value: 'up', label: COUNT_MODE_LABELS.up },
              { value: 'max', label: COUNT_MODE_LABELS.max },
            ]}
            className="w-full"
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="plan-multiplier">流量倍率（默认 1.0）</Label>
          <Input
            id="plan-multiplier"
            type="number"
            step="0.1"
            min={0.1}
            max={100}
            className="tabular-mono"
            value={multiplier}
            onChange={(e) => setMultiplier(e.target.value)}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="plan-rate">单入站限速（Mbps，0 = 不限）</Label>
          <Input
            id="plan-rate"
            type="number"
            min={0}
            className="tabular-mono"
            value={rateMbps}
            onChange={(e) => setRateMbps(e.target.value)}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="plan-conns">单入站并发上限（0 = 不限）</Label>
          <Input
            id="plan-conns"
            type="number"
            min={0}
            className="tabular-mono"
            value={maxConns}
            onChange={(e) => setMaxConns(e.target.value)}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="plan-max-online-ips">最大在线 IP 数（0 = 不限）</Label>
          <Input
            id="plan-max-online-ips"
            type="number"
            min={0}
            className="tabular-mono"
            value={maxOnlineIPs}
            onChange={(e) => setMaxOnlineIPs(e.target.value)}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label>超限动作</Label>
          <Select
            value={onlineIPAction}
            onChange={(v) => setOnlineIPAction(v === 'reject' ? 'reject' : 'alert')}
            options={[
              { value: 'alert', label: '仅告警（允许连接并触发告警）' },
              { value: 'reject', label: '拒绝新 IP（超限时拒绝新来源 IP）' },
            ]}
            className="w-full"
          />
        </div>

        <div className="flex flex-col gap-1.5 sm:col-span-2">
          <Label htmlFor="plan-note">备注（可选）</Label>
          <Input
            id="plan-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="例如：仅含亚太优化线路"
          />
        </div>

        {/* SubNode multi-select ordered by global sort, grouped by server */}
        <div className="flex flex-col gap-2 sm:col-span-2">
          <div className="flex items-center justify-between gap-2">
            <Label>包含的订阅节点（已选 {selectedSubNodes.length} 个）</Label>
            <span className="text-[11px] text-muted-foreground">
              按订阅节点全局顺序排列；已隐藏节点不可勾选
            </span>
          </div>
          {subNodesQ.isLoading ? (
            <p className="text-[12px] text-muted-foreground">正在加载订阅节点列表…</p>
          ) : groupedSubNodes.length === 0 ? (
            <p className="rounded-[8px] border border-dashed border-border bg-muted/40 py-4 text-center text-[12px] text-muted-foreground">
              暂无订阅节点，请先在「入站」页面创建入站
            </p>
          ) : (
            <div className="flex max-h-72 flex-col gap-3 overflow-y-auto rounded-[8px] border border-border bg-muted/30 p-3">
              {groupedSubNodes.map((ng) => {
                const collapsed = Boolean(collapsedNodes[ng.nodeId])
                const nodeAllChecked =
                  ng.selectableIds.length > 0 &&
                  ng.selectableIds.every((id) => selectedSubNodes.includes(id))
                return (
                  <div
                    key={ng.nodeId}
                    data-plan-subnode-group={ng.nodeName}
                    className="flex flex-col gap-2"
                  >
                    <div className="flex items-center justify-between gap-2 border-b border-border/60 pb-1">
                      <button
                        type="button"
                        onClick={() => toggleCollapseNode(ng.nodeId)}
                        className="flex cursor-pointer items-center gap-1 text-[12px] font-semibold text-foreground hover:text-primary-ink"
                      >
                        {collapsed ? (
                          <ChevronRight className="size-3.5 text-muted-foreground" />
                        ) : (
                          <ChevronDown className="size-3.5 text-muted-foreground" />
                        )}
                        <span>{ng.nodeName}</span>
                        <span className="tabular-mono text-[11px] font-normal text-muted-foreground">
                          ({ng.items.length})
                        </span>
                      </button>
                      <button
                        type="button"
                        disabled={ng.selectableIds.length === 0}
                        onClick={() => toggleBatch(ng.selectableIds)}
                        className="cursor-pointer text-[11px] text-primary-ink hover:underline disabled:cursor-not-allowed disabled:text-muted-foreground disabled:no-underline"
                      >
                        {nodeAllChecked ? '取消全选本服务器' : '全选本服务器'}
                      </button>
                    </div>
                    {!collapsed && (
                      <div className="flex flex-col gap-1.5">
                        {ng.items.map(({ sn, globalRank }) => {
                          const checked = selectedSubNodes.includes(sn.id)
                          const hidden = !sn.visible
                          const fallbackName =
                            sn.default_name ||
                            sn.inbound_name ||
                            sn.inbound_tag ||
                            `#${sn.inbound_id}`
                          const displayName = sn.display_name || sn.name || fallbackName
                          const endpoint =
                            sn.kind === 'direct'
                              ? `${sn.node_address || '-'}:${sn.inbound_port || '范围'}`
                              : sn.kind === 'external'
                                ? `${sn.ext_entry_host || '-'}:${sn.ext_entry_port || '-'}`
                                : `${sn.relay_node_name || `#${sn.relay_node_id}`}:${sn.forward_port}`
                          const hiddenTip =
                            '该节点已在订阅节点页隐藏，不会下发给任何用户'

                          return (
                            <div
                              key={sn.id}
                              data-plan-subnode-item=""
                              data-plan-subnode-id={sn.id}
                              data-plan-subnode-hidden={hidden ? '1' : '0'}
                              title={hidden ? hiddenTip : undefined}
                              className={`flex items-center justify-between gap-2 rounded-[6px] border px-2.5 py-1.5 text-[12px] transition-colors ${
                                hidden
                                  ? 'border-border/70 bg-muted/50 text-muted-foreground opacity-75'
                                  : checked
                                    ? 'border-primary bg-primary-soft/60 text-foreground'
                                    : 'border-border bg-card text-foreground-secondary hover:bg-muted/50'
                              }`}
                            >
                              <label
                                className={`flex min-w-0 flex-1 items-center gap-2 ${
                                  hidden ? 'cursor-not-allowed' : 'cursor-pointer'
                                }`}
                              >
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  disabled={hidden}
                                  onChange={() => toggleSubNode(sn)}
                                  className="size-3.5 shrink-0 accent-[var(--primary)] disabled:cursor-not-allowed"
                                />
                                <span className="tabular-mono shrink-0 text-[11px] text-muted-foreground">
                                  #{globalRank}
                                </span>
                                <ProtocolBadge protocol={sn.protocol} />
                                <span className="min-w-0 flex-1 truncate font-medium">
                                  {displayName}
                                </span>
                                <span className="tabular-mono hidden shrink-0 text-[11px] text-muted-foreground sm:inline">
                                  {endpoint}
                                </span>
                              </label>
                              <span className="flex shrink-0 items-center gap-1">
                                <Badge
                                  variant={
                                    sn.kind === 'direct'
                                      ? 'teal'
                                      : sn.kind === 'external'
                                        ? 'warning'
                                        : 'default'
                                  }
                                  className="text-[10px]"
                                >
                                  {sn.kind === 'direct'
                                    ? '直连'
                                    : sn.kind === 'external'
                                      ? '外部'
                                      : '中转'}
                                </Badge>
                                {hidden && (
                                  <Badge
                                    variant="warning"
                                    className="text-[10px]"
                                    title={hiddenTip}
                                  >
                                    已隐藏
                                  </Badge>
                                )}
                                {hidden && checked && (
                                  <button
                                    type="button"
                                    onClick={() => uncheckHiddenSubNode(sn.id)}
                                    className="cursor-pointer rounded px-1 py-0.5 text-[11px] text-destructive hover:bg-destructive-soft hover:underline"
                                    title="从套餐中取消勾选该已隐藏节点"
                                  >
                                    取消勾选
                                  </button>
                                )}
                              </span>
                            </div>
                          )
                        })}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </form>
    </Dialog>
  )
}
