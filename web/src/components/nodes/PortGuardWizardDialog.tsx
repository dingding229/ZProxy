import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  formatPortGuardReason,
  useConfirmNodePortGuard,
  useNodePortGuard,
  usePortGuardCountdown,
  useRollbackNodePortGuard,
  useScanNodePortGuard,
  useUpdateNodePortGuard,
  type PortGuardConfig,
  type PortGuardDrop,
  type PortGuardListener,
  type PortGuardPort,
  type PortGuardScanResponse,
} from '@/api/portGuard'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'

interface CustomPortRow {
  id: string
  proto: 'tcp' | 'udp'
  port: string
  end: string
  cidrs: string
}

function listenerKey(l: Pick<PortGuardListener, 'proto' | 'port'>): string {
  return `${l.proto.toLowerCase()}:${l.port}`
}

function isExactUnrestrictedPort(
  l: Pick<PortGuardListener, 'proto' | 'port'>,
  ports: PortGuardPort[],
): boolean {
  const lp = l.proto.toLowerCase()
  return ports.some(
    (p) =>
      p.proto.toLowerCase() === lp &&
      p.port === l.port &&
      (!p.end || p.end === p.port) &&
      (p.cidrs?.length ?? 0) === 0,
  )
}

function isCoveredByRestrictedOrRange(
  l: Pick<PortGuardListener, 'proto' | 'port'>,
  ports: PortGuardPort[],
): boolean {
  const lp = l.proto.toLowerCase()
  return ports.some((p) => {
    if (p.proto.toLowerCase() !== lp) return false
    const isRange = Boolean(p.end && p.end > p.port)
    const isRestricted = (p.cidrs?.length ?? 0) > 0
    if (!isRange && !isRestricted) return false
    const end = isRange ? p.end : p.port
    return l.port >= p.port && l.port <= end
  })
}

function parseSSHPortsInput(raw: string): { ports: number[]; valid: boolean } {
  const parts = raw
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (parts.length === 0) return { ports: [], valid: false }
  const out: number[] = []
  const seen = new Set<number>()
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return { ports: [], valid: false }
    const n = Number(p)
    if (!Number.isInteger(n) || n < 1 || n > 65535) return { ports: [], valid: false }
    if (!seen.has(n)) {
      seen.add(n)
      out.push(n)
    }
  }
  return { ports: out, valid: out.length > 0 }
}

function formatPortEntry(p: { proto: string; port: number; end?: number; cidrs?: string[] }): string {
  const range = p.end && p.end > p.port ? `${p.port}-${p.end}` : `${p.port}`
  const cidrSuffix = p.cidrs && p.cidrs.length > 0 ? `（限 ${p.cidrs.join(', ')}）` : ''
  return `${p.proto.toUpperCase()} ${range}${cidrSuffix}`
}

export function PortGuardWizardDialog({
  open,
  onOpenChange,
  nodeId,
  nodeName,
  currentConfig,
  drops = [],
  isEditing = false,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  nodeId: number
  nodeName: string
  currentConfig?: PortGuardConfig
  drops?: PortGuardDrop[]
  isEditing?: boolean
}) {
  const [step, setStep] = useState<'scan' | 'review' | 'countdown'>('scan')
  const [scanData, setScanData] = useState<PortGuardScanResponse | null>(null)
  const [scanError, setScanError] = useState('')
  const [checkedKeys, setCheckedKeys] = useState<Set<string>>(new Set())
  const [customRows, setCustomRows] = useState<CustomPortRow[]>([])
  const [manualSSHInput, setManualSSHInput] = useState('')
  const [sshAck, setSshAck] = useState(false)
  const [pendingRev, setPendingRev] = useState<number>(0)
  const [initialDeadlineIn, setInitialDeadlineIn] = useState<number | undefined>(undefined)
  const [initialDeadlineAt, setInitialDeadlineAt] = useState<number>(0)
  const [initialAnchorKey, setInitialAnchorKey] = useState<number>(0)

  const scanM = useScanNodePortGuard(nodeId)
  const updateM = useUpdateNodePortGuard(nodeId)
  const confirmM = useConfirmNodePortGuard(nodeId)
  const rollbackM = useRollbackNodePortGuard(nodeId)
  const guardQ = useNodePortGuard(nodeId, { enabled: open && step === 'countdown' })

  const existingPorts = useMemo(() => currentConfig?.ports ?? [], [currentConfig?.ports])
  const dropKeySet = useMemo(
    () => new Set(drops.map((d) => `${d.proto.toLowerCase()}:${d.port}`)),
    [drops],
  )

  const { dirty: isDirty, rebaseline } = useModalDirty(
    open && step !== 'countdown',
    {
      checkedKeys,
      customRows: customRows.map(({ proto, port, end, cidrs }) => ({ proto, port, end, cidrs })),
      manualSSHInput,
    },
    { ready: Boolean(scanData) },
  )

  const runScan = async () => {
    setScanError('')
    try {
      const res = await scanM.mutateAsync()
      setScanData(res)
      const listeners = res.listeners ?? []
      const controllable = listeners.filter(
        (l) => !l.uncontrolled && l.kind !== 'zproxy' && l.kind !== 'ssh' && l.kind !== 'docker',
      )

      if (isEditing) {
        // 编辑模式：严格按现有配置勾选；未放行的不勾，已有 CIDR/范围覆盖的也不以无限制重复加入
        const initChecked = new Set<string>()
        for (const l of controllable) {
          if (
            !isCoveredByRestrictedOrRange(l, existingPorts) &&
            isExactUnrestrictedPort(l, existingPorts)
          ) {
            initChecked.add(listenerKey(l))
          }
        }
        setCheckedKeys(initChecked)
      } else {
        // 首次开启（当前未生效）：拿不准就放行，默认全选其他监听端口
        const initChecked = new Set<string>()
        for (const l of controllable) {
          if (!isCoveredByRestrictedOrRange(l, existingPorts)) {
            initChecked.add(listenerKey(l))
          }
        }
        setCheckedKeys(initChecked)
      }

      // 预填已有自定义端口（保留所有范围、CIDR 限制，以及不在当前监听列表中的单端口）
      const controllableSet = new Set(controllable.map(listenerKey))
      const existingCustom = existingPorts.filter(
        (p) =>
          (p.end && p.end > p.port) ||
          (p.cidrs && p.cidrs.length > 0) ||
          !controllableSet.has(`${p.proto.toLowerCase()}:${p.port}`),
      )
      setCustomRows(
        existingCustom.map((p, idx) => ({
          id: `init-${idx}-${p.proto}-${p.port}`,
          proto: p.proto,
          port: String(p.port),
          end: p.end && p.end > p.port ? String(p.end) : '',
          cidrs: (p.cidrs ?? []).join(', '),
        })),
      )
      setManualSSHInput((currentConfig?.ssh_ports ?? []).join(', '))
      setSshAck(false)
      rebaseline()
    } catch (err) {
      setScanError(err instanceof Error ? err.message : '扫描节点端口失败')
    }
  }

  useEffect(() => {
    if (!open) return
    setStep('scan')
    setScanData(null)
    setScanError('')
    setPendingRev(0)
    setInitialDeadlineIn(undefined)
    setInitialDeadlineAt(0)
    setInitialAnchorKey(0)
    void runScan()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, nodeId])

  const liveStatus = guardQ.data?.status
  const liveState = liveStatus?.state
  const effectiveDeadlineIn =
    liveStatus?.deadline_in !== undefined ? liveStatus.deadline_in : initialDeadlineIn
  const effectiveDeadlineAt =
    liveStatus?.deadline_at && liveStatus.deadline_at > 0
      ? liveStatus.deadline_at
      : initialDeadlineAt
  const countdownAnchorKey = guardQ.dataUpdatedAt > 0 ? guardQ.dataUpdatedAt : initialAnchorKey

  const isTerminalState =
    step === 'countdown' &&
    (liveState === 'active' ||
      liveState === 'reverted' ||
      liveState === 'error' ||
      liveState === 'off_local' ||
      liveState === 'off')

  const { remainingSec, hasDeadline } = usePortGuardCountdown({
    active: open && step === 'countdown' && !isTerminalState,
    deadlineIn: effectiveDeadlineIn,
    deadlineAt: effectiveDeadlineAt,
    anchorKey: countdownAnchorKey,
  })

  const timedOut = step === 'countdown' && !isTerminalState && hasDeadline && remainingSec === 0
  const showPendingControls = step === 'countdown' && !isTerminalState && !timedOut

  const grouped = useMemo(() => {
    const listeners = scanData?.listeners ?? []
    const autoAllowed: PortGuardListener[] = []
    const controllable: PortGuardListener[] = []
    const dockerMapped: PortGuardListener[] = []
    for (const l of listeners) {
      if (l.uncontrolled || l.kind === 'docker') {
        dockerMapped.push(l)
      } else if (l.kind === 'zproxy' || l.kind === 'ssh') {
        autoAllowed.push(l)
      } else {
        controllable.push(l)
      }
    }
    return { autoAllowed, controllable, dockerMapped }
  }, [scanData])

  const needsManualSSH = Boolean(
    scanData && (scanData.reason === 'ssh_unknown' || (scanData.ssh_ports?.length ?? 0) === 0),
  )
  const parsedManualSSH = useMemo(() => parseSSHPortsInput(manualSSHInput), [manualSSHInput])
  const manualSSHError = useMemo(() => {
    const trimmed = manualSSHInput.trim()
    if (needsManualSSH) {
      if (!trimmed) return '请填写至少一个 SSH 端口（1–65535）'
      if (!parsedManualSSH.valid) return 'SSH 端口格式无效（须为 1–65535 的整数，多个用逗号分隔）'
      return ''
    }
    if (trimmed && !parsedManualSSH.valid) {
      return '手动填写的 SSH 端口格式无效（须为 1–65535 的整数，多个用逗号分隔）'
    }
    return ''
  }, [manualSSHInput, needsManualSSH, parsedManualSSH.valid])

  const parsedCustom = useMemo(() => {
    const valid: PortGuardPort[] = []
    let error = ''
    for (let i = 0; i < customRows.length; i++) {
      const r = customRows[i]
      if (!r.port.trim() && !r.end.trim() && !r.cidrs.trim()) continue
      const p = Number(r.port.trim())
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        error = `第 ${i + 1} 条自定义端口无效（须为 1–65535）`
        break
      }
      let end = 0
      if (r.end.trim()) {
        end = Number(r.end.trim())
        if (!Number.isInteger(end) || end < p || end > 65535) {
          error = `第 ${i + 1} 条端口范围终点须 ≥ 起始端口且 ≤ 65535`
          break
        }
      }
      const cidrs = r.cidrs
        .split(/[\s,，]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      valid.push({ proto: r.proto, port: p, end, cidrs })
    }
    return { valid, error }
  }, [customRows])

  const buildAllowedCustomPorts = () => {
    const ports: Array<{ proto: 'tcp' | 'udp'; port: number; end?: number; cidrs?: string[] }> = []
    for (const l of grouped.controllable) {
      if (
        !isCoveredByRestrictedOrRange(l, parsedCustom.valid) &&
        checkedKeys.has(listenerKey(l))
      ) {
        ports.push({
          proto: l.proto.toLowerCase() === 'udp' ? 'udp' : 'tcp',
          port: l.port,
        })
      }
    }
    for (const c of parsedCustom.valid) {
      ports.push({
        proto: c.proto,
        port: c.port,
        ...(c.end > c.port ? { end: c.end } : {}),
        ...(c.cidrs.length > 0 ? { cidrs: c.cidrs } : {}),
      })
    }
    return ports
  }

  const closedListeners = useMemo(() => {
    return grouped.controllable.filter((l) => {
      if (isCoveredByRestrictedOrRange(l, parsedCustom.valid)) return false
      if (checkedKeys.has(listenerKey(l))) return false
      // 编辑模式下，只有此前处于放行状态的端口才算「本次将被关闭」
      if (isEditing) {
        return isExactUnrestrictedPort(l, existingPorts)
      }
      return true
    })
  }, [grouped.controllable, parsedCustom.valid, checkedKeys, isEditing, existingPorts])

  const canNextToReview =
    Boolean(scanData?.available) &&
    !scanM.isPending &&
    !parsedCustom.error &&
    !manualSSHError &&
    (!needsManualSSH || (parsedManualSSH.valid && sshAck))

  const handleApply = async () => {
    if (manualSSHError) {
      toast.error(manualSSHError)
      return
    }
    const ports = buildAllowedCustomPorts()
    if (ports.length > 200) {
      toast.error('自定义放行端口最多 200 条')
      return
    }
    const sshPorts = manualSSHInput.trim() ? parsedManualSSH.ports : []
    try {
      const res = await updateM.mutateAsync({
        enabled: true,
        ports,
        ssh_ports: sshPorts,
      })
      if (res.status.state === 'active') {
        toast.success('端口防护规则已生效')
        onOpenChange(false)
        return
      }
      setPendingRev(res.revision)
      setInitialDeadlineIn(
        typeof res.status.deadline_in === 'number' ? res.status.deadline_in : undefined,
      )
      setInitialDeadlineAt(
        res.status.deadline_at > 0
          ? res.status.deadline_at
          : Math.floor(Date.now() / 1000) + 120,
      )
      setInitialAnchorKey(Date.now())
      setStep('countdown')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '下发端口防护配置失败')
    }
  }

  const handleConfirm = async () => {
    const rev = guardQ.data?.revision || pendingRev
    if (!rev) return
    try {
      await confirmM.mutateAsync(rev)
      toast.success('已确认保留端口防护规则')
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '确认失败，请稍后重试')
    }
  }

  const handleRollback = async () => {
    const rev = guardQ.data?.revision || pendingRev
    if (!rev) return
    try {
      await rollbackM.mutateAsync(rev)
      toast.success('已立即恢复上一份已确认配置')
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '恢复失败')
    }
  }

  const toggleListener = (k: string) => {
    setCheckedKeys((prev) => {
      const next = new Set(prev)
      if (next.has(k)) next.delete(k)
      else next.add(k)
      return next
    })
  }

  const addCustomRow = () => {
    setCustomRows((prev) => [
      ...prev,
      { id: `custom-${Date.now()}-${prev.length}`, proto: 'tcp', port: '', end: '', cidrs: '' },
    ])
  }

  const dialogTitle =
    step === 'scan'
      ? isEditing
        ? `编辑端口防护 — ${nodeName}`
        : `开启端口防护 — ${nodeName}`
      : step === 'review'
        ? '确认即将关闭的端口'
        : '验证 SSH 登录并确认保留'

  const reasonText = formatPortGuardReason(liveStatus?.reason)
  const stillEffective = Boolean(liveStatus?.effective)

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!updateM.isPending && !confirmM.isPending && !rollbackM.isPending) {
          onOpenChange(next)
        }
      }}
      dirty={isDirty}
      closeable={!updateM.isPending && !confirmM.isPending && !rollbackM.isPending}
      title={dialogTitle}
      description={
        step === 'scan'
          ? isEditing
            ? '已按现有放行配置勾选；未放行或新发现端口默认保持关闭，已有 CIDR/范围限制的端口保留原限制。'
            : '先扫描节点当前对外监听端口；拿不准的端口请保持勾选以免影响现有服务。'
          : step === 'review'
            ? '下发后有 120 秒确认窗口，超时未确认将自动恢复原状。'
            : '关闭此弹窗不会取消倒计时，详情页顶部仍会保留倒计时条。'
      }
      wide
      footer={({ requestClose }) =>
        step === 'scan' ? (
          <>
            <Button variant="outline" onClick={requestClose}>
              取消
            </Button>
            <Button variant="default" onClick={() => setStep('review')} disabled={!canNextToReview}>
              下一步：确认关闭项
            </Button>
          </>
        ) : step === 'review' ? (
          <>
            <Button variant="outline" onClick={() => setStep('scan')} disabled={updateM.isPending}>
              上一步
            </Button>
            <Button variant="default" onClick={() => void handleApply()} disabled={updateM.isPending}>
              {updateM.isPending ? (
                <>
                  <Loader2 className="size-3.5 animate-spin" />
                  下发中…
                </>
              ) : (
                '下发并进入 120 秒确认'
              )}
            </Button>
          </>
        ) : !showPendingControls ? (
          <Button variant="default" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
        ) : (
          <>
            <Button
              variant="outline"
              onClick={() => void handleRollback()}
              disabled={rollbackM.isPending || confirmM.isPending}
            >
              <RotateCcw className="size-3.5" />
              {rollbackM.isPending ? '恢复中…' : '立即恢复'}
            </Button>
            <Button
              variant="default"
              onClick={() => void handleConfirm()}
              disabled={confirmM.isPending || rollbackM.isPending}
            >
              <CheckCircle2 className="size-3.5" />
              {confirmM.isPending ? '确认中…' : '能登录，确认保留'}
            </Button>
          </>
        )
      }
    >
      {step === 'scan' && (
        <div className="flex flex-col gap-4">
          {scanM.isPending ? (
            <div className="flex items-center justify-center gap-2 py-10 text-[13px] text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              正在扫描节点监听端口与防火墙环境…
            </div>
          ) : scanError ? (
            <div className="flex flex-col gap-2 rounded-[10px] border border-destructive/30 bg-destructive-soft p-3.5 text-[12.5px] text-destructive">
              <div>扫描失败：{scanError}</div>
              <div>
                <Button size="xs" variant="outline" onClick={() => void runScan()}>
                  <RefreshCw className="size-3" />
                  重新扫描
                </Button>
              </div>
            </div>
          ) : scanData && !scanData.available ? (
            <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive/30 bg-destructive-soft p-3.5 text-[12.5px] text-destructive">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <div className="flex flex-col gap-1">
                <div className="font-semibold">当前节点无法启用端口防护</div>
                <div>{formatPortGuardReason(scanData.reason) || scanData.error || '环境不满足要求'}</div>
              </div>
            </div>
          ) : scanData ? (
            <>
              {/* SSH 未识别强制手动确认 / 已识别时可选补充 */}
              {needsManualSSH ? (
                <div className="flex flex-col gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft p-3.5 text-[12px] text-warning">
                  <div className="flex items-start gap-2 font-semibold">
                    <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                    <span>未能自动识别到 SSH 端口（ssh_unknown），为防锁死服务器必须手动填写</span>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="pg-manual-ssh" className="text-foreground">
                      SSH 端口（必填，多个用逗号分隔）
                    </Label>
                    <Input
                      id="pg-manual-ssh"
                      value={manualSSHInput}
                      onChange={(e) => setManualSSHInput(e.target.value)}
                      placeholder="例如：22 或 2222"
                      className="font-mono"
                    />
                    {manualSSHError && (
                      <p className="m-0 text-[12px] text-destructive">{manualSSHError}</p>
                    )}
                  </div>
                  <label className="flex cursor-pointer items-center gap-2 text-foreground">
                    <input
                      type="checkbox"
                      checked={sshAck}
                      onChange={(e) => setSshAck(e.target.checked)}
                      className="size-4 accent-primary"
                    />
                    <span>我确认上述 SSH 端口准确无误</span>
                  </label>
                </div>
              ) : (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="pg-manual-ssh">额外手动放行 SSH 端口（可选，与自动识别取并集）</Label>
                  <Input
                    id="pg-manual-ssh"
                    value={manualSSHInput}
                    onChange={(e) => setManualSSHInput(e.target.value)}
                    placeholder="留空则仅使用自动识别的 SSH 端口，多个用逗号分隔"
                    className="font-mono"
                  />
                  {manualSSHError && (
                    <p className="m-0 text-[12px] text-destructive">{manualSSHError}</p>
                  )}
                </div>
              )}

              {/* 已自动放行：ZProxy、SSH */}
              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <Label>已自动放行（ZProxy 与 SSH）</Label>
                  <Button size="xs" variant="ghost" onClick={() => void runScan()}>
                    <RefreshCw className="size-3" />
                    重新扫描
                  </Button>
                </div>
                <div className="flex flex-wrap gap-1.5 rounded-[8px] border border-border bg-muted/25 p-3">
                  {(scanData.ssh_ports ?? []).map((p) => (
                    <Badge key={`ssh-${p}`} variant="success" className="font-mono">
                      TCP {p} · SSH
                    </Badge>
                  ))}
                  {grouped.autoAllowed
                    .filter((l) => l.kind !== 'ssh' || !(scanData.ssh_ports ?? []).includes(l.port))
                    .map((l) => (
                      <Badge key={listenerKey(l)} variant="info" className="font-mono">
                        {l.proto.toUpperCase()} {l.port}
                        {l.kind === 'ssh' ? ' · SSH' : l.process ? ` · ${l.process}` : ' · ZProxy'}
                      </Badge>
                    ))}
                  {(scanData.ssh_ports ?? []).length === 0 && grouped.autoAllowed.length === 0 && (
                    <span className="text-[12px] text-muted-foreground">未检测到自动放行端口</span>
                  )}
                </div>
              </div>

              {/* 其他监听端口 */}
              <div className="flex flex-col gap-2">
                <Label>
                  {isEditing
                    ? '其他对外监听端口（按现有配置勾选，取消将关闭，勾选将放行）'
                    : '其他对外监听端口（默认全部放行，取消勾选表示将关闭）'}
                </Label>
                {grouped.controllable.length === 0 ? (
                  <div className="rounded-[8px] border border-border bg-muted/20 px-3 py-2.5 text-[12px] text-muted-foreground">
                    未检测到其他对外监听端口
                  </div>
                ) : (
                  <div className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/20 p-2.5">
                    {grouped.controllable.map((l) => {
                      const k = listenerKey(l)
                      const coveredByCustom = isCoveredByRestrictedOrRange(l, parsedCustom.valid)
                      const checked = coveredByCustom || checkedKeys.has(k)
                      const wasAllowed = isExactUnrestrictedPort(l, existingPorts)
                      const hadDrops = dropKeySet.has(k)
                      return (
                        <label
                          key={k}
                          className="flex cursor-pointer items-center justify-between gap-2 rounded-[6px] border border-border bg-card px-3 py-2 text-[12px] hover:bg-accent"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <input
                              type="checkbox"
                              checked={checked}
                              disabled={coveredByCustom}
                              onChange={() => toggleListener(k)}
                              className="size-4 shrink-0 accent-primary disabled:cursor-not-allowed"
                            />
                            <span className="font-mono font-semibold text-foreground">
                              {l.proto.toUpperCase()} {l.port}
                            </span>
                            <span className="truncate text-muted-foreground">
                              {l.process || '未知进程 / 内核'}
                            </span>
                          </div>
                          <div className="flex shrink-0 items-center gap-1.5">
                            {coveredByCustom ? (
                              <Badge variant="info">已由自定义规则放行</Badge>
                            ) : isEditing && !wasAllowed && !checked ? (
                              <Badge variant={hadDrops ? 'default' : 'warning'}>
                                {hadDrops ? '当前已关闭' : '新发现'}
                              </Badge>
                            ) : checked ? (
                              <Badge variant="success">放行</Badge>
                            ) : (
                              <Badge variant="destructive">将关闭</Badge>
                            )}
                          </div>
                        </label>
                      )
                    })}
                  </div>
                )}
              </div>

              {/* Docker 映射：只读 + 说明管不到 */}
              {grouped.dockerMapped.length > 0 && (
                <div className="flex flex-col gap-1.5">
                  <Label>Docker 映射端口（只读）</Label>
                  <div className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/20 p-3 text-[12px]">
                    <div className="text-muted-foreground">
                      以下端口由 Docker 映射（经由 forward 链转发），本机 input 端口防护管不到，如需限制请改 Docker 绑定或云安全组：
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {grouped.dockerMapped.map((l) => (
                        <Badge key={listenerKey(l)} variant="default" className="font-mono">
                          {l.proto.toUpperCase()} {l.port}
                          {l.process ? ` · ${l.process}` : ''}
                        </Badge>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {/* 手动放行自定义端口/范围/CIDR */}
              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <Label>手动添加放行端口（可选，支持范围与来源 CIDR）</Label>
                  <Button type="button" size="xs" variant="outline" onClick={addCustomRow}>
                    <Plus className="size-3" />
                    添加端口
                  </Button>
                </div>
                {customRows.length > 0 && (
                  <div className="flex flex-col gap-2">
                    {customRows.map((row) => (
                      <div
                        key={row.id}
                        data-testid="pg-custom-row"
                        className="grid grid-cols-1 gap-2 rounded-[8px] border border-border bg-muted/20 p-2.5 sm:grid-cols-[88px_104px_112px_minmax(0,1fr)_auto]"
                      >
                        <Select
                          value={row.proto}
                          onChange={(v) =>
                            setCustomRows((prev) =>
                              prev.map((x) => (x.id === row.id ? { ...x, proto: v as 'tcp' | 'udp' } : x)),
                            )
                          }
                          options={[
                            { value: 'tcp', label: 'TCP' },
                            { value: 'udp', label: 'UDP' },
                          ]}
                          className="w-full [&>button]:min-w-0"
                          ariaLabel="协议"
                        />
                        <Input
                          type="number"
                          min={1}
                          max={65535}
                          placeholder="端口"
                          value={row.port}
                          onChange={(e) =>
                            setCustomRows((prev) =>
                              prev.map((x) => (x.id === row.id ? { ...x, port: e.target.value } : x)),
                            )
                          }
                          className="font-mono"
                          aria-label="起始端口"
                        />
                        <Input
                          type="number"
                          min={1}
                          max={65535}
                          placeholder="终点(可选)"
                          value={row.end}
                          onChange={(e) =>
                            setCustomRows((prev) =>
                              prev.map((x) => (x.id === row.id ? { ...x, end: e.target.value } : x)),
                            )
                          }
                          className="font-mono"
                          aria-label="范围终点"
                        />
                        <Input
                          placeholder="限来源 CIDR（留空=任意，逗号分隔）"
                          value={row.cidrs}
                          onChange={(e) =>
                            setCustomRows((prev) =>
                              prev.map((x) => (x.id === row.id ? { ...x, cidrs: e.target.value } : x)),
                            )
                          }
                          className="font-mono text-[12px]"
                          aria-label="来源 CIDR"
                        />
                        <Button
                          type="button"
                          size="xs"
                          variant="ghost"
                          className="text-destructive"
                          onClick={() => setCustomRows((prev) => prev.filter((x) => x.id !== row.id))}
                          aria-label="删除自定义端口"
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
                {parsedCustom.error && (
                  <p className="m-0 text-[12px] text-destructive">{parsedCustom.error}</p>
                )}
              </div>
            </>
          ) : null}
        </div>
      )}

      {step === 'review' && (
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-2 rounded-[10px] border border-warning-border bg-warning-soft p-3.5 text-[12.5px] text-warning">
            <div className="flex items-center gap-2 font-semibold">
              <AlertTriangle className="size-4 shrink-0" />
              <span>以下当前监听端口将被关闭（不再接受外部新连接）</span>
            </div>
            {closedListeners.length === 0 ? (
              <p className="m-0 text-foreground-secondary">没有端口会被关闭。</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {closedListeners.map((l) => (
                  <Badge key={listenerKey(l)} variant="destructive" className="font-mono">
                    {l.proto.toUpperCase()} {l.port}
                    {l.process ? `（${l.process}）` : ''}
                  </Badge>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/25 p-3 text-[12px]">
            <div className="font-semibold text-foreground">本次将放行的自定义 / 勾选端口：</div>
            <div className="flex flex-wrap gap-1.5">
              {buildAllowedCustomPorts().length === 0 ? (
                <span className="text-muted-foreground">仅自动放行 ZProxy 与 SSH 端口</span>
              ) : (
                buildAllowedCustomPorts().map((p, idx) => (
                  <Badge key={`${p.proto}-${p.port}-${idx}`} variant="info" className="font-mono">
                    {formatPortEntry(p)}
                  </Badge>
                ))
              )}
            </div>
          </div>

          <div className="rounded-[8px] border border-border bg-muted/30 px-3.5 py-2.5 text-[12px] leading-relaxed text-muted-foreground">
            提示：端口防护仅在本机 nftables 生效，云服务商安全组与外部防火墙仍需自行设置。如不慎断连，可在机器本地执行{' '}
            <code className="font-mono text-foreground">zproxy-agent -portguard-off</code> 立即解除。
          </div>
        </div>
      )}

      {step === 'countdown' && (
        <div className="flex flex-col gap-4">
          {liveState === 'active' ? (
            <div className="flex items-start gap-2.5 rounded-[10px] border border-success/30 bg-success-soft p-4 text-[13px] text-success">
              <ShieldCheck className="mt-0.5 size-5 shrink-0" />
              <div className="font-semibold">端口防护已确认并持续生效</div>
            </div>
          ) : liveState === 'error' ? (
            <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive/30 bg-destructive-soft p-4 text-[13px] text-destructive">
              <AlertTriangle className="mt-0.5 size-5 shrink-0" />
              <div className="flex flex-col gap-1">
                <div className="font-semibold">
                  {stillEffective ? '变更应用失败，已保持上一份规则仍在防护中' : '端口防护应用失败，节点已自动放行'}
                </div>
                {reasonText && <div className="text-[12px]">{reasonText}</div>}
              </div>
            </div>
          ) : liveState === 'off_local' ? (
            <div className="flex items-start gap-2.5 rounded-[10px] border border-border bg-muted/40 p-4 text-[13px] text-foreground">
              <AlertTriangle className="mt-0.5 size-5 shrink-0 text-muted-foreground" />
              <div className="flex flex-col gap-1">
                <div className="font-semibold">端口防护已通过本机急救命令关闭</div>
                <div className="text-[12px] text-muted-foreground">节点已删表放行，本次待确认变更已终止。</div>
              </div>
            </div>
          ) : liveState === 'off' ? (
            <div className="flex items-start gap-2.5 rounded-[10px] border border-border bg-muted/40 p-4 text-[13px] text-foreground">
              <div className="font-semibold">端口防护已关闭</div>
            </div>
          ) : liveState === 'reverted' || timedOut ? (
            <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft p-4 text-[13px] text-warning">
              <RotateCcw className="mt-0.5 size-5 shrink-0" />
              <div className="flex flex-col gap-1">
                <div className="font-semibold">
                  {stillEffective ? '超时未确认，已恢复到上一份规则，仍在防护中' : '超时未确认，已自动恢复'}
                </div>
                <div className="text-[12px]">
                  {stillEffective
                    ? '节点已回退到变更前的已确认规则并继续防护；请检查 SSH 端口配置后重试。'
                    : '节点已自动关闭端口防护恢复原状，请检查 SSH 端口配置后重试。'}
                </div>
              </div>
            </div>
          ) : (
            <>
              <div className="flex flex-col items-center gap-2 rounded-[10px] border border-warning-border bg-warning-soft p-5 text-center">
                <div className="flex items-center gap-2 text-[13px] font-semibold text-warning">
                  <Clock className="size-4" />
                  <span>等待确认，超时将自动恢复</span>
                </div>
                <div className="tabular-mono text-[34px] font-bold leading-none text-foreground">
                  {remainingSec} 秒
                </div>
              </div>

              <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive/35 bg-destructive-soft p-3.5 text-[13px] leading-relaxed text-destructive">
                <Terminal className="mt-0.5 size-4 shrink-0" />
                <div className="flex flex-col gap-1">
                  <div className="font-bold">请新开一个 SSH 窗口测试能否登录</div>
                  <div className="text-[12px]">
                    已建立的 SSH 连接不会断开，<strong>不能作为验证依据</strong>。请务必新建一次 SSH 登录测试，确认可正常登录后再点击「能登录，确认保留」。
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </Dialog>
  )
}
