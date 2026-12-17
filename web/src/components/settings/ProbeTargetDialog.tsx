import { useEffect, useMemo, useRef, useState, type ClipboardEvent, type FormEvent } from 'react'
import { Info, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  COMMON_PROBE_PRESETS,
  useBatchCreateProbeTargets,
  useProbeTargets,
  useUpdateProbeTarget,
  type ProbeTarget,
} from '@/api/probes'
import { ApiError } from '@/api/http'
import {
  MAX_PROBE_TARGETS,
  canonicalizeProbeAddr,
  formatProbeAddr,
  parseProbeTargetPaste,
  probeNameTooLong,
  splitProbeAddr,
  validateProbeHost,
  validateProbePort,
  validateProbeTargetRows,
  type ProbeTargetDraftRow,
} from '@/lib/probeTargets'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'

function makeRow(id: number, init?: Partial<Omit<ProbeTargetDraftRow, 'id'>>): ProbeTargetDraftRow {
  return {
    id: `pt-row-${id}`,
    name: init?.name ?? '',
    host: init?.host ?? '',
    port: init?.port ?? '',
  }
}

export function ProbeTargetDialog({
  open,
  onOpenChange,
  existing,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  existing: ProbeTarget | null
}) {
  const targetsQ = useProbeTargets()
  const existingTargets = useMemo(() => targetsQ.data?.targets ?? [], [targetsQ.data?.targets])

  const batchCreateMut = useBatchCreateProbeTargets()
  const updateMut = useUpdateProbeTarget()

  const nextRowIdRef = useRef(1)
  const allocRow = (init?: Partial<Omit<ProbeTargetDraftRow, 'id'>>) => {
    const id = nextRowIdRef.current++
    return makeRow(id, init)
  }

  // 添加模式：多行草稿
  const [rows, setRows] = useState<ProbeTargetDraftRow[]>(() => [makeRow(0)])
  const [rowErrors, setRowErrors] = useState<Record<string, string>>({})
  const [hasValidated, setHasValidated] = useState(false)

  // 编辑模式：单行表单
  const [editName, setEditName] = useState('')
  const [editHost, setEditHost] = useState('')
  const [editPort, setEditPort] = useState('')

  // 共用字段
  const [enabled, setEnabled] = useState(true)
  const [errMsg, setErrMsg] = useState('')

  const dirtySnapshot = useMemo(
    () =>
      existing
        ? { mode: 'edit', editName, editHost, editPort, enabled }
        : {
            mode: 'add',
            rows: rows.map((r) => ({ name: r.name, host: r.host, port: r.port })),
            enabled,
          },
    [existing, editName, editHost, editPort, rows, enabled],
  )

  const { dirty: isDirty, rebaseline } = useModalDirty(open, dirtySnapshot)

  useEffect(() => {
    if (!open) return
    setErrMsg('')
    setRowErrors({})
    setHasValidated(false)
    if (existing) {
      const split = splitProbeAddr(existing.addr)
      setEditName(existing.name)
      setEditHost(split.host)
      setEditPort(split.port || (existing.port > 0 ? String(existing.port) : ''))
      setEnabled(existing.enabled)
    } else {
      nextRowIdRef.current = 2
      setRows([makeRow(1)])
      setEnabled(true)
    }
    rebaseline()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, existing?.id, rebaseline])

  const existingAddrList = useMemo(
    () =>
      existingTargets
        .filter((t) => !existing || t.id !== existing.id)
        .map((t) => canonicalizeProbeAddr(t.addr)),
    [existingTargets, existing],
  )

  const existingAddrSet = useMemo(() => new Set(existingAddrList), [existingAddrList])

  // 当前草稿中已填好的规范化地址（用于禁用已加入的快捷填充）
  const draftAddrSet = useMemo(() => {
    const set = new Set<string>()
    for (const r of rows) {
      const h = validateProbeHost(r.host)
      const p = validateProbePort(r.port)
      if (h.ok && p.ok) {
        set.add(formatProbeAddr(h.canonicalHost, p.port, h.isIPv6))
      }
    }
    return set
  }, [rows])

  // 提交失败后实时重算逐行错误，修正某行时错误立刻消失
  useEffect(() => {
    if (!existing && hasValidated) {
      const res = validateProbeTargetRows(rows, existingAddrList)
      setRowErrors(res.rowErrors)
    }
  }, [existing, hasValidated, rows, existingAddrList])

  const updateRowField = (rowId: string, field: 'name' | 'host' | 'port', value: string) => {
    setRows((prev) => prev.map((r) => (r.id === rowId ? { ...r, [field]: value } : r)))
    setErrMsg('')
  }

  const handleAddRow = () => {
    if (rows.length >= MAX_PROBE_TARGETS) return
    setRows((prev) => [...prev, allocRow()])
    setErrMsg('')
  }

  const handleRemoveRow = (rowId: string) => {
    if (rows.length <= 1) return
    setRows((prev) => prev.filter((r) => r.id !== rowId))
    setRowErrors((prev) => {
      if (!(rowId in prev)) return prev
      const next = { ...prev }
      delete next[rowId]
      return next
    })
    setErrMsg('')
  }

  const handleAddressPaste = (rowIndex: number, e: ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData('text')
    if (!text) return
    const parsed = parseProbeTargetPaste(text)
    if (parsed.length === 0) return

    // 多行粘贴：自动拆为多行替换当前行（最多不超过上限）
    if (parsed.length > 1) {
      e.preventDefault()
      setRows((prev) => {
        const before = prev.slice(0, rowIndex)
        const after = prev.slice(rowIndex + 1)
        const budget = Math.max(1, MAX_PROBE_TARGETS - before.length - after.length)
        const nextRows = parsed.slice(0, budget).map((item) =>
          allocRow({
            name: item.name,
            host: item.host,
            port: item.port,
          }),
        )
        return [...before, ...nextRows, ...after]
      })
      setErrMsg('')
      return
    }

    // 单行粘贴：若带端口或名称则自动拆分填入对应列
    const item = parsed[0]
    if (item.hasExplicitPort || item.name) {
      e.preventDefault()
      setRows((prev) =>
        prev.map((r, idx) =>
          idx === rowIndex
            ? {
                ...r,
                name: r.name.trim() ? r.name : item.name,
                host: item.host,
                port: item.port,
              }
            : r,
        ),
      )
      setErrMsg('')
    }
  }

  const handleQuickFillPreset = (preset: (typeof COMMON_PROBE_PRESETS)[number]) => {
    const canon = canonicalizeProbeAddr(preset.addr)
    if (existingAddrSet.has(canon) || draftAddrSet.has(canon)) return
    const { host, port } = splitProbeAddr(preset.addr)
    setRows((prev) => {
      if (
        prev.length > 0 &&
        !prev[0].name.trim() &&
        !prev[0].host.trim() &&
        !prev[0].port.trim()
      ) {
        return [{ ...prev[0], name: preset.name, host, port }, ...prev.slice(1)]
      }
      if (prev.length >= MAX_PROBE_TARGETS) return prev
      return [...prev, allocRow({ name: preset.name, host, port })]
    })
    setErrMsg('')
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()

    if (existing) {
      const hostRes = validateProbeHost(editHost)
      if (!hostRes.ok) {
        setErrMsg(hostRes.error)
        return
      }
      const portRes = validateProbePort(editPort)
      if (!portRes.ok) {
        setErrMsg(portRes.error)
        return
      }
      const finalName = editName.trim() || hostRes.canonicalHost
      if (probeNameTooLong(finalName)) {
        setErrMsg('名称长度不能超过 128 个字符')
        return
      }
      const nextAddr = formatProbeAddr(hostRes.canonicalHost, portRes.port, hostRes.isIPv6)
      const origAddr = canonicalizeProbeAddr(existing.addr)
      const addrOrPortChanged = nextAddr !== origAddr

      if (addrOrPortChanged && existingAddrSet.has(nextAddr)) {
        setErrMsg(`该地址已存在于探测目标列表中（${nextAddr}）`)
        return
      }

      setErrMsg('')
      try {
        if (existing.kind === 'node' && !addrOrPortChanged) {
          await updateMut.mutateAsync({
            id: existing.id,
            req: {
              name: finalName,
              kind: 'node',
              node_id: existing.node_id,
              port: portRes.port,
              enabled,
            },
          })
        } else {
          await updateMut.mutateAsync({
            id: existing.id,
            req: {
              name: finalName,
              kind: 'custom',
              node_id: 0,
              addr: nextAddr,
              enabled,
            },
          })
        }
        toast.success('探测目标已更新')
        onOpenChange(false)
      } catch (err) {
        setErrMsg(err instanceof ApiError ? err.message : '保存探测目标失败')
      }
      return
    }

    // 批量添加模式
    setHasValidated(true)
    const validation = validateProbeTargetRows(rows, existingAddrList)
    setRowErrors(validation.rowErrors)
    if (!validation.valid) {
      setErrMsg('请先修正标红行的错误后再提交')
      return
    }

    setErrMsg('')
    try {
      await batchCreateMut.mutateAsync({
        targets: validation.payload,
        enabled,
      })
      toast.success(`已添加 ${validation.payload.length} 个探测目标并下发`)
      onOpenChange(false)
    } catch (err) {
      setErrMsg(err instanceof ApiError ? err.message : '添加探测目标失败')
    }
  }

  const isPending = batchCreateMut.isPending || updateMut.isPending

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty}
      closeable={!isPending}
      wide={!existing}
      title={existing ? `编辑探测目标 · ${existing.name}` : '添加探测目标'}
      description={
        existing
          ? undefined
          : '每台在线服务器都会定期对这些地址做 TCPing，并记录延迟和丢包'
      }
      footer={({ requestClose }) => (
        <>
          <Button type="button" variant="outline" onClick={requestClose} disabled={isPending}>
            取消
          </Button>
          <Button variant="default" type="submit" form="probe-target-form" disabled={isPending}>
            {existing
              ? isPending
                ? '保存中…'
                : '保存'
              : isPending
                ? '添加中…'
                : `添加 ${rows.length} 个目标`}
          </Button>
        </>
      )}
    >
      <form id="probe-target-form" onSubmit={handleSubmit} className="flex flex-col gap-3.5" noValidate>
        {existing ? (
          <>
            {existing.kind === 'node' && (
              <div className="flex items-start gap-2 rounded-[8px] border border-border bg-muted/60 px-3 py-2 text-[12px] text-muted-foreground">
                <Info className="mt-0.5 size-4 shrink-0 text-primary-ink" />
                <span>
                  当前为旧版服务器目标{existing.node_name ? `（${existing.node_name}）` : ''}：仅修改名称或启用状态时保持服务器类型；修改地址或端口后将自动转为自定义 TCPing 目标。
                </span>
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="pt-edit-name">名称（可选）</Label>
              <Input
                id="pt-edit-name"
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                placeholder="留空时默认使用目标地址"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_110px]">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="pt-edit-host">目标地址（域名、IPv4 或 IPv6）</Label>
                <Input
                  id="pt-edit-host"
                  className="tabular-mono"
                  value={editHost}
                  onChange={(e) => {
                    setEditHost(e.target.value)
                    setErrMsg('')
                  }}
                  placeholder="例如：198.51.100.10 或 example.com"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="pt-edit-port">端口</Label>
                <Input
                  id="pt-edit-port"
                  className="tabular-mono"
                  inputMode="numeric"
                  value={editPort}
                  onChange={(e) => {
                    setEditPort(e.target.value)
                    setErrMsg('')
                  }}
                  placeholder="443"
                />
              </div>
            </div>
          </>
        ) : (
          <>
            {/* 快捷填充 */}
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[12px] text-muted-foreground">快捷填充：</span>
              {COMMON_PROBE_PRESETS.map((preset) => {
                const canon = canonicalizeProbeAddr(preset.addr)
                const alreadyAdded = existingAddrSet.has(canon) || draftAddrSet.has(canon)
                return (
                  <Button
                    key={preset.addr}
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={alreadyAdded || rows.length >= MAX_PROBE_TARGETS}
                    onClick={() => handleQuickFillPreset(preset)}
                  >
                    {preset.label}
                    {alreadyAdded ? '（已添加）' : ''}
                  </Button>
                )
              })}
            </div>

            {/* 桌面端列标题 */}
            <div className="hidden grid-cols-[minmax(0,1fr)_minmax(0,1.45fr)_88px_32px] gap-2 px-0.5 text-[12px] font-medium text-muted-foreground sm:grid">
              <span>名称（可选）</span>
              <span>TCPing 地址（支持粘贴多行）</span>
              <span>端口</span>
              <span className="sr-only">操作</span>
            </div>

            {/* 多行输入列表 */}
            <div className="flex max-h-[340px] flex-col gap-2.5 overflow-y-auto pr-0.5">
              {rows.map((row, idx) => {
                const rowErr = rowErrors[row.id]
                return (
                  <div
                    key={row.id}
                    data-testid={`probe-target-row-${idx}`}
                    className="flex flex-col gap-1.5 rounded-[8px] border border-border/80 bg-muted/25 p-2.5 sm:border-0 sm:bg-transparent sm:p-0"
                  >
                    <div className="grid grid-cols-[minmax(0,1fr)_88px] gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.45fr)_88px_32px] sm:items-center">
                      {/* 名称（390px 位于第二行左侧，sm+ 位于第一列） */}
                      <div className="order-3 col-span-1 sm:order-1">
                        <Input
                          value={row.name}
                          onChange={(e) => updateRowField(row.id, 'name', e.target.value)}
                          placeholder="名称（可选）"
                          aria-label={`第 ${idx + 1} 行名称`}
                        />
                      </div>

                      {/* 地址（390px 位于第一行左侧，sm+ 位于第二列） */}
                      <div className="order-1 col-span-1 sm:order-2">
                        <Input
                          className="tabular-mono"
                          value={row.host}
                          onChange={(e) => updateRowField(row.id, 'host', e.target.value)}
                          onPaste={(e) => handleAddressPaste(idx, e)}
                          placeholder="域名 / IPv4 / IPv6"
                          aria-label={`第 ${idx + 1} 行地址`}
                          aria-invalid={Boolean(rowErr)}
                        />
                      </div>

                      {/* 端口（390px 位于第一行右侧，sm+ 位于第三列） */}
                      <div className="order-2 col-span-1 sm:order-3">
                        <Input
                          className="tabular-mono"
                          inputMode="numeric"
                          value={row.port}
                          onChange={(e) => updateRowField(row.id, 'port', e.target.value)}
                          placeholder="443"
                          aria-label={`第 ${idx + 1} 行端口`}
                          aria-invalid={Boolean(rowErr)}
                        />
                      </div>

                      {/* 删除按钮（390px 位于第二行右侧，sm+ 位于第四列） */}
                      <div className="order-4 flex justify-end sm:order-4">
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          disabled={rows.length <= 1}
                          title="删除此行"
                          aria-label={`删除第 ${idx + 1} 行`}
                          className="text-muted-foreground hover:bg-destructive-soft hover:text-destructive disabled:opacity-40"
                          onClick={() => handleRemoveRow(row.id)}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    </div>

                    {rowErr && (
                      <p
                        data-testid={`probe-target-row-error-${idx}`}
                        className="m-0 text-[12px] text-destructive"
                      >
                        {rowErr}
                      </p>
                    )}
                  </div>
                )
              })}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={rows.length >= MAX_PROBE_TARGETS}
                onClick={handleAddRow}
              >
                <Plus className="size-3.5" />
                添加一行
              </Button>
              <span className="text-[11.5px] text-muted-foreground">
                在地址栏粘贴多行（如 <code className="tabular-mono">host:port</code>、<code className="tabular-mono">名称 host:port</code>）可自动拆行
              </span>
            </div>
          </>
        )}

        <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted px-3 py-2.5">
          <div>
            <div className="text-[13px] font-semibold">启用探测</div>
            <div className="text-[12px] text-muted-foreground">
              {existing ? '启用后由所有在线服务器周期 TCPing 测速' : '作用于本次添加的全部探测目标'}
            </div>
          </div>
          <Switch checked={enabled} onChange={setEnabled} ariaLabel="启用探测" />
        </div>

        {errMsg && <p className="m-0 text-[12px] text-destructive">{errMsg}</p>}
      </form>
    </Dialog>
  )
}
