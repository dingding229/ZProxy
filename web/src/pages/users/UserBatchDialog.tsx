import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, CheckCircle2, Eye, Loader2, RefreshCw, XCircle } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import { usePlans } from '@/api/plans'
import {
  useBatchUsers,
  type BatchItemSnapshot,
  type BatchUserAction,
  type BatchUserResult,
  type BatchUsersResponse,
} from '@/api/users'
import { fmtBytes } from '@/lib/format'
import { formatShortDate } from '@/lib/plans'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

const ACTION_META: Record<
  BatchUserAction,
  {
    title: string
    desc: string
    confirmLabel: string
    destructive?: boolean
    warning?: string
  }
> = {
  enable: {
    title: '批量启用用户',
    desc: '启用所选用户并统一推送配置到关联服务器；已是启用状态的用户将自动跳过。',
    confirmLabel: '确认启用',
  },
  disable: {
    title: '批量停用用户',
    desc: '停用所选用户，断开其当前活跃连接并阻止新连接；已是停用状态的用户将自动跳过。',
    confirmLabel: '确认停用',
    destructive: true,
    warning: '停用后所选用户的活跃代理连接将立即断开，请确认影响范围后再执行。',
  },
  renew: {
    title: '批量续期套餐',
    desc: '延长所选用户匹配套餐的有效期（已到期套餐将恢复为生效）；永久套餐自动跳过。',
    confirmLabel: '确认续期',
  },
  add_traffic: {
    title: '批量追加流量',
    desc: '在当前计量周期为所选用户的限量套餐追加临时附加流量；不限量套餐自动跳过。',
    confirmLabel: '确认追加',
  },
  reset_usage: {
    title: '批量重置用量',
    desc: '将所选用户匹配套餐的本周期已入账流量清零，并重置告警标记；仅清零已入账余额，同 UTC 小时内后续到达的迟报流量仍按原规则扣费。',
    confirmLabel: '确认重置',
    destructive: true,
    warning: '重置用量后，本周期已入账流量将立即清零且无法撤销（同 UTC 小时内的迟报流量仍会按原规则扣费）。',
  },
  assign_plan: {
    title: '批量开通套餐',
    desc: '为所选用户开通指定套餐模板；默认跳过已持有同模板套餐的用户。',
    confirmLabel: '确认开通',
  },
  change_plan: {
    title: '批量更换套餐',
    desc: '在同一事务内将所选用户持有的原套餐全部替换为目标套餐；已持有目标套餐或未持有原套餐的用户自动跳过。',
    confirmLabel: '确认更换',
    destructive: true,
    warning: '更换套餐后，新套餐的本周期用量将从 0 重新计算，原套餐实例将被删除。',
  },
  delete: {
    title: '批量删除用户',
    desc: '永久删除所选用户及其所有协议凭据、套餐实例与入站关联，并立即断开活跃连接。',
    confirmLabel: '永久删除',
    destructive: true,
    warning: '此操作不可撤销！删除后用户凭据与套餐记录无法恢复。',
  },
}

function generateRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return `req-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`
}

function formatSnapshot(snap?: BatchItemSnapshot): string {
  if (!snap) return '—'
  if (snap.status && !snap.plans?.length) return snap.status
  if (snap.plans && snap.plans.length > 0) {
    const parts = snap.plans.map((p) => {
      const exp = p.expires_at > 0 ? formatShortDate(p.expires_at) : '永久'
      const quota =
        p.quota_bytes > 0
          ? fmtBytes(p.quota_bytes + Math.max(0, p.extra_bytes))
          : '不限量'
      return `${p.plan_name}（${exp} / ${quota} / 已用 ${fmtBytes(p.used_bytes)}）`
    })
    return snap.note ? `${parts.join('；')} · ${snap.note}` : parts.join('；')
  }
  return snap.note || '—'
}

function ResultStatusBadge({
  status,
  isPreview,
}: {
  status: BatchUserResult['status']
  isPreview: boolean
}) {
  if (status === 'ok') return <Badge variant="success">{isPreview ? '将执行' : '成功'}</Badge>
  if (status === 'skipped') return <Badge variant="default">跳过</Badge>
  return <Badge variant="destructive">失败</Badge>
}

type UncertainState = {
  kind: 'network' | 'in_progress' | 'unknown' | 'expired'
  message: string
} | null

export function UserBatchDialog({
  open,
  onOpenChange,
  action,
  userIds,
  onCompleted,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  action: BatchUserAction | null
  userIds: number[]
  onCompleted?: (resp: BatchUsersResponse, action: BatchUserAction) => void
}) {
  const plansQ = usePlans()
  const plans = useMemo(() => plansQ.data ?? [], [plansQ.data])
  const batchMut = useBatchUsers()

  const [targetUserIds, setTargetUserIds] = useState<number[]>(userIds)
  const [planId, setPlanId] = useState('0')
  const [fromPlanId, setFromPlanId] = useState('')
  const [toPlanId, setToPlanId] = useState('')
  const [days, setDays] = useState('30')
  const [trafficGib, setTrafficGib] = useState('10')
  const [expiresMode, setExpiresMode] = useState<'template' | 'days' | 'permanent'>('template')
  const [priority, setPriority] = useState('100')
  const [allowDuplicate, setAllowDuplicate] = useState(false)
  const [keepExpiry, setKeepExpiry] = useState(true)
  const [note, setNote] = useState('')
  const [confirmCount, setConfirmCount] = useState('')

  const [preview, setPreview] = useState<BatchUsersResponse | null>(null)
  const [execResult, setExecResult] = useState<BatchUsersResponse | null>(null)
  const [formErr, setFormErr] = useState('')
  const [uncertain, setUncertain] = useState<UncertainState>(null)
  const pendingReqIdRef = useRef<string | null>(null)

  // 打开弹窗或切换动作时重置状态
  useEffect(() => {
    if (!open || !action) return
    setTargetUserIds(userIds)
    setPlanId(action === 'assign_plan' ? (plans[0] ? String(plans[0].id) : '') : '0')
    setFromPlanId(plans[0] ? String(plans[0].id) : '')
    setToPlanId(plans[1] ? String(plans[1].id) : plans[0] ? String(plans[0].id) : '')
    setDays('30')
    setTrafficGib('10')
    setExpiresMode('template')
    setPriority('100')
    setAllowDuplicate(false)
    setKeepExpiry(true)
    setNote('')
    setConfirmCount('')
    setPreview(null)
    setExecResult(null)
    setFormErr('')
    setUncertain(null)
    pendingReqIdRef.current = null
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, action])

  // 套餐列表异步加载完成后补充默认下拉选项
  useEffect(() => {
    if (!open || !action || plans.length === 0) return
    if (action === 'assign_plan' && !planId) {
      setPlanId(String(plans[0].id))
    }
    if (action === 'change_plan') {
      if (!fromPlanId) setFromPlanId(String(plans[0].id))
      if (!toPlanId) setToPlanId(String((plans[1] ?? plans[0]).id))
    }
  }, [open, action, plans, planId, fromPlanId, toPlanId])

  const invalidatePreview = () => {
    if (uncertain !== null) return
    setPreview(null)
    setExecResult(null)
    setFormErr('')
    pendingReqIdRef.current = null
  }

  const meta = action ? ACTION_META[action] : null

  const buildParams = (): { ok: true; params: Record<string, unknown> } | { ok: false; err: string } => {
    if (!action) return { ok: false, err: '未指定动作' }
    switch (action) {
      case 'enable':
      case 'disable':
        return { ok: true, params: {} }
      case 'renew': {
        const d = Number(days.trim())
        if (!Number.isInteger(d) || d < 1 || d > 3650) {
          return { ok: false, err: '续期天数须为 1–3650 之间的整数' }
        }
        return { ok: true, params: { plan_id: Number(planId) || 0, days: d } }
      }
      case 'add_traffic': {
        const g = Number(trafficGib.trim())
        if (!Number.isFinite(g) || g <= 0) {
          return { ok: false, err: '追加流量须大于 0 GiB' }
        }
        const bytes = Math.round(g * 1024 * 1024 * 1024)
        if (bytes <= 0 || bytes > 1024 * 1024 * 1024 * 1024 * 1024) {
          return { ok: false, err: '追加流量超出允许上限（1 PiB）' }
        }
        return { ok: true, params: { plan_id: Number(planId) || 0, bytes } }
      }
      case 'reset_usage':
        return { ok: true, params: { plan_id: Number(planId) || 0 } }
      case 'assign_plan': {
        const pid = Number(planId)
        if (!pid) return { ok: false, err: '请选择要开通的套餐模板' }
        const prio = Number(priority.trim())
        if (!Number.isInteger(prio) || prio < 0 || prio > 10000) {
          return { ok: false, err: '优先级须为 0–10000 之间的整数' }
        }
        const p: Record<string, unknown> = {
          plan_id: pid,
          expires: expiresMode,
          priority: prio,
          allow_duplicate: allowDuplicate,
          note: note.trim(),
        }
        if (expiresMode === 'days') {
          const d = Number(days.trim())
          if (!Number.isInteger(d) || d < 1 || d > 3650) {
            return { ok: false, err: '有效天数须为 1–3650 之间的整数' }
          }
          p.days = d
        }
        return { ok: true, params: p }
      }
      case 'change_plan': {
        const fromId = Number(fromPlanId)
        const toId = Number(toPlanId)
        if (!fromId || !toId) return { ok: false, err: '请选择原套餐与目标套餐' }
        if (fromId === toId) return { ok: false, err: '原套餐与目标套餐不能相同' }
        return {
          ok: true,
          params: { from_plan_id: fromId, to_plan_id: toId, keep_expiry: keepExpiry },
        }
      }
      case 'delete': {
        const cnt = Number(confirmCount.trim())
        if (!Number.isInteger(cnt) || cnt !== targetUserIds.length) {
          return { ok: false, err: `请输入要删除的人数「${targetUserIds.length}」以确认` }
        }
        return { ok: true, params: { confirm_count: cnt } }
      }
    }
  }

  const handlePreview = async (idsOverride?: number[]) => {
    if (!action || uncertain !== null) return
    const built = buildParams()
    if (!built.ok) {
      setFormErr(built.err)
      return
    }
    setFormErr('')
    try {
      const res = await batchMut.mutateAsync({
        dry_run: true,
        user_ids: idsOverride ?? targetUserIds,
        action,
        params: built.params,
      })
      setPreview(res)
      setExecResult(null)
    } catch (err) {
      const msg = err instanceof Error ? err.message : '预览失败'
      setFormErr(msg)
      toast.error(msg)
    }
  }

  const handleExecute = async (reuseRequestId = false) => {
    if (!action) return
    // 结果未知期间只能复用同一个 request_id 重试，不允许生成新 ID 重复执行
    if (uncertain !== null && !reuseRequestId) return
    const built = buildParams()
    if (!built.ok) {
      setFormErr(built.err)
      return
    }
    setFormErr('')
    const isLookup = reuseRequestId && Boolean(pendingReqIdRef.current)
    const reqId = isLookup ? pendingReqIdRef.current! : generateRequestId()
    pendingReqIdRef.current = reqId
    try {
      const res = await batchMut.mutateAsync({
        request_id: reqId,
        dry_run: false,
        lookup_only: isLookup || undefined,
        user_ids: targetUserIds,
        action,
        params: built.params,
      })
      pendingReqIdRef.current = null
      setUncertain(null)
      setExecResult(res)
      toast.success(
        `批量执行完成：成功 ${res.summary.ok}，跳过 ${res.summary.skipped}，失败 ${res.summary.failed}`,
      )
      onCompleted?.(res, action)
    } catch (err) {
      const msg = err instanceof Error ? err.message : '批量执行失败'
      if (err instanceof ApiError) {
        if (err.status === 410 && err.code === 'batch_request_expired') {
          // R2-19：幂等凭据已过期或服务端未找到记录，禁止自动升级成新写操作，提示人工核账
          setUncertain({
            kind: 'expired',
            message:
              '该请求 ID 的幂等凭据已过期或服务端未找到记录，无法自动确认原操作是否已执行。请关闭弹窗并刷新用户列表人工核账，确认未生效后再重新发起。',
          })
          toast.error('幂等凭据已过期，请刷新页面人工核账')
          return
        }
        if (err.status === 409 && err.code === 'batch_in_progress') {
          // 同一 request_id 仍在服务端执行中：保留原 ID，允许稍后只读查询结果
          setUncertain({
            kind: 'in_progress',
            message:
              '该请求仍在服务端执行中，可稍候点击「查询执行结果」获取结果（只读查询，不会重复执行；幂等凭据保留 10 分钟，超期后请刷新页面人工核账）。',
          })
          toast.error('仍在执行，请稍候查询结果')
          return
        }
        if (err.status === 503 && err.code === 'idempotency_capacity_exceeded') {
          // 幂等记录已满，本次确定尚未执行：可安全清除 ID 并允许稍后重新提交
          pendingReqIdRef.current = null
          setUncertain(null)
          setFormErr(msg)
          toast.error(msg)
          return
        }
        if (err.status === 409 && err.code === 'batch_result_unknown') {
          // 服务端中途异常退出，结果未知：禁止生成新 ID，提示先刷新核对
          setUncertain({
            kind: 'unknown',
            message: '该批量请求执行中途发生异常，结果未知。请关闭弹窗并刷新页面人工核账后再决定是否重新操作。',
          })
          toast.error('执行结果未知，请先刷新人工核账')
          return
        }
        if (err.status === 409 && err.code === 'batch_busy') {
          // 被另一个批量任务占用，本次确定尚未执行：可安全清除 ID 并允许重新提交
          pendingReqIdRef.current = null
          setUncertain(null)
          setFormErr(msg)
          toast.error(msg)
          return
        }
        if (err.status === 502 || err.status === 503 || err.status === 504 || err.status >= 500) {
          // 502/503/504 及其他 5xx 均按结果未知处理，保留同一 request_id，仅允许只读查结果
          setUncertain({
            kind: 'network',
            message: `请求结果未知（${msg}），可点击「查询执行结果」向服务端核实（只读查询，不会重复执行；若超过 10 分钟凭据有效期或服务端未收到，请刷新页面人工核账）。`,
          })
          toast.error(msg)
          return
        }
        if (err.status >= 400 && err.status < 500) {
          pendingReqIdRef.current = null
          setUncertain(null)
          setFormErr(msg)
          toast.error(msg)
          return
        }
      }
      // 网络中断 / 超时等非 HTTP 响应：保留同一个 request_id，锁定为结果未知，仅允许只读查结果
      setUncertain({
        kind: 'network',
        message: `请求未收到明确结果（${msg}），可点击「查询执行结果」向服务端核实（只读查询，不会重复执行；若超过 10 分钟凭据有效期或服务端未收到，请刷新页面人工核账）。`,
      })
      toast.error(msg)
    }
  }

  const handleRetryFailed = () => {
    if (!execResult) return
    const failedIds = execResult.results
      .filter((r) => r.status === 'failed')
      .map((r) => r.user_id)
    if (failedIds.length === 0) return
    setTargetUserIds(failedIds)
    setConfirmCount('')
    setPreview(null)
    setExecResult(null)
    setUncertain(null)
    pendingReqIdRef.current = null
    if (action !== 'delete') {
      void handlePreview(failedIds)
    }
  }

  const busy = batchMut.isPending
  const inputsDisabled = busy || uncertain !== null
  const isDirty = Boolean(
    !execResult &&
      (uncertain !== null ||
        preview !== null ||
        confirmCount.trim() !== '' ||
        note.trim() !== '' ||
        days !== '30' ||
        trafficGib !== '10'),
  )

  const handleDialogOpenChange = (nextOpen: boolean) => {
    if (!nextOpen && uncertain !== null) {
      toast.warning('批量操作结果未知，请先刷新用户列表核对实际状态后再操作')
    }
    onOpenChange(nextOpen)
  }

  const planOptionsWithAll = useMemo(
    () => [
      { value: '0', label: '名下全部套餐' },
      ...plans.map((p) => ({ value: String(p.id), label: p.name })),
    ],
    [plans],
  )
  const planOptionsOnly = useMemo(
    () => plans.map((p) => ({ value: String(p.id), label: p.name })),
    [plans],
  )

  const activeTableData = execResult ?? preview

  return (
    <Dialog
      open={open && action !== null}
      onOpenChange={handleDialogOpenChange}
      dirty={isDirty}
      closeable={!busy}
      wide
      title={meta ? `${meta.title}（已选 ${targetUserIds.length} 人）` : '批量操作'}
      description={meta?.desc}
      footer={({ requestClose }) =>
        execResult ? (
          <>
            {execResult.summary.failed > 0 && (
              <Button variant="outline" size="sm" onClick={handleRetryFailed}>
                <RefreshCw className="size-3.5" />
                只重试失败的（{execResult.summary.failed}）
              </Button>
            )}
            <Button variant="default" size="sm" onClick={() => onOpenChange(false)}>
              完成
            </Button>
          </>
        ) : uncertain ? (
          uncertain.kind === 'unknown' || uncertain.kind === 'expired' ? (
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => handleDialogOpenChange(false)}
            >
              关闭并人工核账
            </Button>
          ) : (
            <>
              <Button variant="outline" size="sm" onClick={requestClose} disabled={busy}>
                关闭（先核账）
              </Button>
              <Button
                variant="default"
                size="sm"
                disabled={busy || !pendingReqIdRef.current}
                onClick={() => void handleExecute(true)}
              >
                {busy ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
                {busy ? '查询中…' : '查询执行结果'}
              </Button>
            </>
          )
        ) : (
          <>
            <Button variant="outline" size="sm" onClick={requestClose} disabled={busy}>
              取消
            </Button>
            {!preview ? (
              <Button
                variant="default"
                size="sm"
                disabled={busy || targetUserIds.length === 0}
                onClick={() => void handlePreview()}
              >
                {busy ? <Loader2 className="size-3.5 animate-spin" /> : <Eye className="size-3.5" />}
                {busy ? '预览中…' : '预览影响'}
              </Button>
            ) : (
              <Button
                variant={meta?.destructive ? 'destructive' : 'default'}
                size="sm"
                disabled={busy || preview.summary.ok === 0}
                onClick={() => void handleExecute(false)}
              >
                {busy ? <Loader2 className="size-3.5 animate-spin" /> : null}
                {busy ? '执行中…' : `${meta?.confirmLabel ?? '确认执行'}（${preview.summary.ok}）`}
              </Button>
            )}
          </>
        )
      }
    >
      <div className="flex flex-col gap-4">
        {meta?.warning && !execResult && (
          <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2.5 text-[12.5px] text-warning">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>{meta.warning}</span>
          </div>
        )}

        {/* 参数表单（执行完成后隐藏，仅展示结果） */}
        {!execResult && action && (
          <div className="flex flex-col gap-3">
            {(action === 'renew' || action === 'add_traffic' || action === 'reset_usage') && (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <Label>目标套餐</Label>
                  <Select
                    value={planId}
                    disabled={inputsDisabled}
                    onChange={(v) => {
                      setPlanId(v)
                      invalidatePreview()
                    }}
                    options={planOptionsWithAll}
                    className="w-full"
                  />
                </div>
                {action === 'renew' && (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="ub-days">续期天数（1–3650）</Label>
                    <Input
                      id="ub-days"
                      type="number"
                      min={1}
                      max={3650}
                      disabled={inputsDisabled}
                      className="tabular-mono"
                      value={days}
                      onChange={(e) => {
                        setDays(e.target.value)
                        invalidatePreview()
                      }}
                    />
                  </div>
                )}
                {action === 'add_traffic' && (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="ub-gib">追加流量（GiB）</Label>
                    <Input
                      id="ub-gib"
                      type="number"
                      step="any"
                      min={0.1}
                      disabled={inputsDisabled}
                      className="tabular-mono"
                      value={trafficGib}
                      onChange={(e) => {
                        setTrafficGib(e.target.value)
                        invalidatePreview()
                      }}
                    />
                  </div>
                )}
              </div>
            )}

            {action === 'assign_plan' && (
              <div className="flex flex-col gap-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label>套餐模板</Label>
                    <Select
                      value={planId}
                      disabled={inputsDisabled}
                      onChange={(v) => {
                        setPlanId(v)
                        invalidatePreview()
                      }}
                      options={planOptionsOnly}
                      placeholder="选择套餐模板"
                      className="w-full"
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label>有效期方式</Label>
                    <Select
                      value={expiresMode}
                      disabled={inputsDisabled}
                      onChange={(v) => {
                        setExpiresMode(v as 'template' | 'days' | 'permanent')
                        invalidatePreview()
                      }}
                      options={[
                        { value: 'template', label: '按模板默认时长' },
                        { value: 'days', label: '自定义天数' },
                        { value: 'permanent', label: '永久有效' },
                      ]}
                      className="w-full"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {expiresMode === 'days' && (
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="ub-assign-days">有效天数（1–3650）</Label>
                      <Input
                        id="ub-assign-days"
                        type="number"
                        min={1}
                        max={3650}
                        disabled={inputsDisabled}
                        className="tabular-mono"
                        value={days}
                        onChange={(e) => {
                          setDays(e.target.value)
                          invalidatePreview()
                        }}
                      />
                    </div>
                  )}
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="ub-priority">优先级（越小越优先）</Label>
                    <Input
                      id="ub-priority"
                      type="number"
                      min={0}
                      max={10000}
                      disabled={inputsDisabled}
                      className="tabular-mono"
                      value={priority}
                      onChange={(e) => {
                        setPriority(e.target.value)
                        invalidatePreview()
                      }}
                    />
                  </div>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="ub-note">备注（可选）</Label>
                  <Input
                    id="ub-note"
                    disabled={inputsDisabled}
                    value={note}
                    onChange={(e) => {
                      setNote(e.target.value)
                      invalidatePreview()
                    }}
                    placeholder="例如：活动赠送"
                  />
                </div>
                <label className="inline-flex items-center gap-2 text-[13px] cursor-pointer">
                  <Checkbox
                    checked={allowDuplicate}
                    disabled={inputsDisabled}
                    onChange={(v) => {
                      setAllowDuplicate(v)
                      invalidatePreview()
                    }}
                    ariaLabel="允许重复开通同模板套餐"
                  />
                  <span>允许为已持有该模板的用户重复开通（默认跳过）</span>
                </label>
              </div>
            )}

            {action === 'change_plan' && (
              <div className="flex flex-col gap-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label>原套餐（将被替换）</Label>
                    <Select
                      value={fromPlanId}
                      disabled={inputsDisabled}
                      onChange={(v) => {
                        setFromPlanId(v)
                        invalidatePreview()
                      }}
                      options={planOptionsOnly}
                      placeholder="选择原套餐"
                      className="w-full"
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label>目标套餐（新开通）</Label>
                    <Select
                      value={toPlanId}
                      disabled={inputsDisabled}
                      onChange={(v) => {
                        setToPlanId(v)
                        invalidatePreview()
                      }}
                      options={planOptionsOnly}
                      placeholder="选择目标套餐"
                      className="w-full"
                    />
                  </div>
                </div>
                <label className="inline-flex items-center gap-2 text-[13px] cursor-pointer">
                  <Checkbox
                    checked={keepExpiry}
                    disabled={inputsDisabled}
                    onChange={(v) => {
                      setKeepExpiry(v)
                      invalidatePreview()
                    }}
                    ariaLabel="保留原套餐到期时间"
                  />
                  <span>保留原套餐到期时间（取消勾选则按目标模板时长重新计算）</span>
                </label>
              </div>
            )}

            {action === 'delete' && (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ub-confirm-count">
                  请输入要删除的人数「{targetUserIds.length}」以确认
                </Label>
                <Input
                  id="ub-confirm-count"
                  type="number"
                  min={1}
                  disabled={inputsDisabled}
                  className="tabular-mono max-w-[200px]"
                  placeholder={String(targetUserIds.length)}
                  value={confirmCount}
                  onChange={(e) => {
                    setConfirmCount(e.target.value)
                    invalidatePreview()
                  }}
                />
              </div>
            )}
          </div>
        )}

        {formErr && (
          <div className="flex items-start gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive">
            <XCircle className="mt-0.5 size-4 shrink-0" />
            <span>{formErr}</span>
          </div>
        )}

        {uncertain && (
          <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12.5px] text-warning">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>{uncertain.message}</span>
          </div>
        )}

        {/* 预览 / 执行结果汇总与明细 */}
        {activeTableData && (
          <div className="flex flex-col gap-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2 text-[12.5px]">
              <div className="flex items-center gap-1.5 font-semibold text-foreground">
                {execResult ? (
                  <CheckCircle2 className="size-4 text-success" />
                ) : (
                  <Eye className="size-4 text-primary-ink" />
                )}
                <span>{execResult ? '执行结果汇总' : '预览影响汇总（尚未写入）'}</span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant="success">
                  {execResult ? '成功' : '将执行'} {activeTableData.summary.ok}
                </Badge>
                <Badge variant="default">跳过 {activeTableData.summary.skipped}</Badge>
                {activeTableData.summary.failed > 0 && (
                  <Badge variant="destructive">失败 {activeTableData.summary.failed}</Badge>
                )}
              </div>
            </div>

            <div className="max-h-[280px] overflow-auto rounded-[8px] border border-border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-[120px]">用户</TableHead>
                    <TableHead className="w-[72px]">状态</TableHead>
                    <TableHead>变更说明 / 前后对比</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {activeTableData.results.map((r) => (
                    <TableRow key={r.user_id}>
                      <TableCell className="font-medium">
                        {r.name || `#${r.user_id}`}
                      </TableCell>
                      <TableCell>
                        <ResultStatusBadge status={r.status} isPreview={!execResult} />
                      </TableCell>
                      <TableCell className="text-[12px]">
                        <div className="text-foreground">{r.message}</div>
                        {(r.before || r.after) && r.status === 'ok' && (
                          <div className="tabular-mono mt-0.5 text-[11px] text-muted-foreground">
                            {formatSnapshot(r.before)} → {formatSnapshot(r.after)}
                          </div>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </div>
        )}
      </div>
    </Dialog>
  )
}
