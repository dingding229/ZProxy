import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { AlertTriangle, Loader2, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useNodeInbounds } from '@/api/inbounds'
import { useForwards } from '@/api/forwards'
import {
  COMMON_PROBE_PRESETS,
  useCreateProbeTarget,
  useDeleteProbeTarget,
  useProbeSettings,
  useProbeTargets,
  useUpdateProbeSettings,
  useUpdateProbeTarget,
  type ProbeKind,
  type ProbeTarget,
} from '@/api/probes'
import { ApiError } from '@/api/http'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'

export function ProbeTargetDialog({
  open,
  onOpenChange,
  existing,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  existing: ProbeTarget | null
}) {
  const nodesQ = useNodes()
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const createMut = useCreateProbeTarget()
  const updateMut = useUpdateProbeTarget()

  const [kind, setKind] = useState<ProbeKind>('node')
  const [name, setName] = useState('')
  const [nodeId, setNodeId] = useState<string>('')
  const [port, setPort] = useState<string>('')
  const [addr, setAddr] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [errMsg, setErrMsg] = useState('')

  const numericNodeId = kind === 'node' ? Number(nodeId) : 0
  const nodeInboundsQ = useNodeInbounds(numericNodeId, { enabled: open && numericNodeId > 0 })
  const nodeForwardsQ = useForwards(
    { node_id: numericNodeId },
    { enabled: open && numericNodeId > 0, refetchInterval: false },
  )

  const tcpPortOptions = useMemo(() => {
    const opts: Array<{ value: string; label: string }> = []
    const seen = new Set<number>()
    for (const ib of nodeInboundsQ.data?.inbounds ?? []) {
      if (ib.port > 0 && ib.protocol !== 'hysteria2' && !seen.has(ib.port)) {
        seen.add(ib.port)
        opts.push({ value: String(ib.port), label: `:${ib.port}（入站 ${ib.tag}）` })
      }
    }
    for (const fw of nodeForwardsQ.data?.forwards ?? []) {
      if (fw.port > 0 && (fw.network === 'tcp' || fw.network === 'tcp+udp') && !seen.has(fw.port)) {
        seen.add(fw.port)
        opts.push({ value: String(fw.port), label: `:${fw.port}（转发 ${fw.name}）` })
      }
    }
    return opts
  }, [nodeInboundsQ.data?.inbounds, nodeForwardsQ.data?.forwards])

  useEffect(() => {
    if (!open) return
    setErrMsg('')
    if (existing) {
      setKind(existing.kind)
      setName(existing.name)
      setNodeId(existing.node_id ? String(existing.node_id) : '')
      setPort(existing.port ? String(existing.port) : '')
      setAddr(existing.addr)
      setEnabled(existing.enabled)
    } else {
      const firstNode = nodes[0]
      setKind('node')
      setName(firstNode ? firstNode.name : '')
      setNodeId(firstNode ? String(firstNode.id) : '')
      setPort('')
      setAddr('')
      setEnabled(true)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, existing?.id])

  useEffect(() => {
    if (open && kind === 'node' && !port && tcpPortOptions.length > 0) {
      setPort(tcpPortOptions[0].value)
    }
  }, [open, kind, port, tcpPortOptions])

  const nodeOptions = useMemo(
    () => nodes.map((n) => ({ value: String(n.id), label: `${n.name} (${n.address})` })),
    [nodes],
  )

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) {
      setErrMsg('请输入目标名称')
      return
    }
    if (kind === 'node') {
      const nid = Number(nodeId)
      const pNum = Number(port)
      if (!nid) {
        setErrMsg('请选择目标节点')
        return
      }
      if (!port.trim()) {
        setErrMsg(
          tcpPortOptions.length === 0
            ? '当前节点暂无入站或转发端口，请手动填写要探测的 TCP 端口号（1–65535），或改用自定义目标'
            : '请选择或输入探测 TCP 端口（1–65535）',
        )
        return
      }
      if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) {
        setErrMsg('探测 TCP 端口须为 1–65535 之间的整数')
        return
      }
      setErrMsg('')
      try {
        if (existing) {
          await updateMut.mutateAsync({
            id: existing.id,
            req: { name: name.trim(), kind: 'node', node_id: nid, port: pNum, enabled },
          })
          toast.success('探测目标已更新')
        } else {
          await createMut.mutateAsync({
            name: name.trim(),
            kind: 'node',
            node_id: nid,
            port: pNum,
            enabled,
          })
          toast.success('探测目标已创建并下发')
        }
        onOpenChange(false)
      } catch (err) {
        setErrMsg(err instanceof ApiError ? err.message : '保存探测目标失败')
      }
    } else {
      const cleanAddr = addr.trim()
      if (!cleanAddr.includes(':')) {
        setErrMsg('自定义目标须为 host:port 格式（例如 1.1.1.1:443）')
        return
      }
      setErrMsg('')
      try {
        if (existing) {
          await updateMut.mutateAsync({
            id: existing.id,
            req: { name: name.trim(), kind: 'custom', node_id: 0, addr: cleanAddr, enabled },
          })
          toast.success('探测目标已更新')
        } else {
          await createMut.mutateAsync({
            name: name.trim(),
            kind: 'custom',
            addr: cleanAddr,
            enabled,
          })
          toast.success('探测目标已创建并下发')
        }
        onOpenChange(false)
      } catch (err) {
        setErrMsg(err instanceof ApiError ? err.message : '保存探测目标失败')
      }
    }
  }

  const isOnlyNodeSelected =
    kind === 'node' && nodes.length === 1 && Number(nodeId) === nodes[0].id

  const isPending = createMut.isPending || updateMut.isPending

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={existing ? `编辑探测目标 · ${existing.name}` : '添加探测目标'}
      footer={
        <>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button type="submit" form="probe-target-form" disabled={isPending}>
            {isPending ? '保存中...' : '保存'}
          </Button>
        </>
      }
    >
      <form id="probe-target-form" onSubmit={handleSubmit} className="flex flex-col gap-3.5" noValidate>
        <div className="flex flex-col gap-1.5">
          <Label>目标类型</Label>
          <SegmentedControl
            value={kind}
            onChange={(v) => {
              setKind(v as ProbeKind)
              setErrMsg('')
            }}
            className="w-full"
            items={[
              { value: 'node', label: '节点目标（自动取节点地址）' },
              { value: 'custom', label: '自定义 host:port' },
            ]}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="pt-name">显示名称</Label>
          <Input
            id="pt-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={kind === 'node' ? '例如：东京-1' : '例如：Cloudflare DNS'}
          />
        </div>

        {kind === 'node' ? (
          <>
            <div className="flex flex-col gap-1.5">
              <Label>目标节点</Label>
              <Select
                value={nodeId}
                onChange={(val) => {
                  setNodeId(val)
                  setPort('')
                  const nd = nodes.find((x) => x.id === Number(val))
                  if (nd && !existing) setName(nd.name)
                }}
                options={nodeOptions}
                className="w-full"
                menuClassName="w-full"
                ariaLabel="选择目标节点"
              />
            </div>

            {isOnlyNodeSelected && (
              <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning-ink">
                <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                <span>
                  只有一台节点时，节点目标不会被探测（节点不探测自己），建议添加自定义目标。
                </span>
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <Label>探测 TCP 端口</Label>
              {tcpPortOptions.length > 0 ? (
                <Select
                  value={port}
                  onChange={setPort}
                  options={tcpPortOptions}
                  placeholder="从该节点的入站或转发端口中选择"
                  className="w-full"
                  menuClassName="w-full"
                  ariaLabel="选择探测 TCP 端口"
                />
              ) : (
                <Input
                  type="number"
                  min={1}
                  max={65535}
                  className="tabular-mono"
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  placeholder="该节点暂无入站/转发 TCP 端口，可手动输入端口号"
                />
              )}
              <p className="m-0 text-[11px] text-muted-foreground">
                节点探测自身目标时会自动跳过。
              </p>
            </div>
          </>
        ) : (
          <div className="flex flex-col gap-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="pt-addr">目标地址（host:port）</Label>
              <Input
                id="pt-addr"
                className="tabular-mono"
                value={addr}
                onChange={(e) => setAddr(e.target.value)}
                placeholder="例如：1.1.1.1:443 或 www.google.com:443"
              />
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-muted-foreground">快捷填充：</span>
              {COMMON_PROBE_PRESETS.map((preset) => (
                <Button
                  key={preset.addr}
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => {
                    setName(preset.name)
                    setAddr(preset.addr)
                    setErrMsg('')
                  }}
                >
                  {preset.label}
                </Button>
              ))}
            </div>
          </div>
        )}

        <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted px-3 py-2.5">
          <div>
            <div className="text-[13px] font-semibold">启用探测</div>
            <div className="text-[12px] text-muted-foreground">启用后下发至所有在线节点周期测速</div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            onClick={() => setEnabled((v) => !v)}
            className={cn(
              'relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full transition-colors cursor-pointer',
              enabled ? 'bg-primary' : 'bg-border-strong',
            )}
          >
            <span
              className={cn(
                'inline-block size-4 rounded-full bg-white shadow transition-transform',
                enabled ? 'translate-x-[19px]' : 'translate-x-[3px]',
              )}
            />
          </button>
        </div>

        {errMsg && <p className="m-0 text-[12px] text-destructive">{errMsg}</p>}
      </form>
    </Dialog>
  )
}

export function ProbeSettingsSection() {
  const settingsQ = useProbeSettings()
  const targetsQ = useProbeTargets()
  const createTargetMut = useCreateProbeTarget()
  const updateSettingsMut = useUpdateProbeSettings()
  const updateTargetMut = useUpdateProbeTarget()
  const deleteTargetMut = useDeleteProbeTarget()

  const [intervalStr, setIntervalStr] = useState('60')
  const [countStr, setCountStr] = useState('5')
  const [settingsErr, setSettingsErr] = useState('')
  const [dialogOpen, setDialogOpen] = useState(false)
  const [editTarget, setEditTarget] = useState<ProbeTarget | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<ProbeTarget | null>(null)
  const [creatingAddr, setCreatingAddr] = useState<string | null>(null)

  useEffect(() => {
    const scrollIfProbeHash = () => {
      if (window.location.hash === '#probe') {
        document.getElementById('probe')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
      }
    }
    const timer = window.setTimeout(scrollIfProbeHash, 100)
    window.addEventListener('hashchange', scrollIfProbeHash)
    return () => {
      window.clearTimeout(timer)
      window.removeEventListener('hashchange', scrollIfProbeHash)
    }
  }, [])

  useEffect(() => {
    if (!settingsQ.data) return
    setIntervalStr(String(settingsQ.data.interval_sec || 60))
    setCountStr(String(settingsQ.data.count || 5))
  }, [settingsQ.data])

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault()
    const iv = Number(intervalStr)
    const cnt = Number(countStr)
    if (!Number.isInteger(iv) || iv < 30 || iv > 3600) {
      setSettingsErr('探测间隔须为 30–3600 秒的整数')
      return
    }
    if (!Number.isInteger(cnt) || cnt < 1 || cnt > 10) {
      setSettingsErr('每次探测次数须为 1–10 的整数')
      return
    }
    setSettingsErr('')
    try {
      await updateSettingsMut.mutateAsync({ interval_sec: iv, count: cnt })
      toast.success('延迟探测参数已保存并下发至所有节点')
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '保存探测参数失败'
      setSettingsErr(msg)
      toast.error(msg)
    }
  }

  const handleToggleTarget = async (t: ProbeTarget) => {
    try {
      await updateTargetMut.mutateAsync({ id: t.id, req: { enabled: !t.enabled } })
      toast.success(t.enabled ? `已停用目标「${t.name}」` : `已启用目标「${t.name}」`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '切换目标状态失败')
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    try {
      await deleteTargetMut.mutateAsync(deleteTarget.id)
      toast.success(`已删除探测目标「${deleteTarget.name}」`)
      setDeleteTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除探测目标失败')
    }
  }

  const targets = useMemo(() => targetsQ.data?.targets ?? [], [targetsQ.data?.targets])
  const existingAddrSet = useMemo(
    () => new Set(targets.map((t) => t.addr.trim().toLowerCase())),
    [targets],
  )

  const handleQuickAddPreset = async (preset: (typeof COMMON_PROBE_PRESETS)[number]) => {
    if (existingAddrSet.has(preset.addr.toLowerCase())) {
      toast.info(`已存在目标 ${preset.addr}`)
      return
    }
    setCreatingAddr(preset.addr)
    try {
      await createTargetMut.mutateAsync({
        name: preset.name,
        kind: 'custom',
        addr: preset.addr,
        enabled: true,
      })
      toast.success(`已添加探测目标「${preset.name}」`)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '添加探测目标失败')
    } finally {
      setCreatingAddr(null)
    }
  }

  return (
    <Card id="probe" className="scroll-mt-4">
      <CardHeader>
        <div>
          <CardTitle>探测目标与参数</CardTitle>
          <CardDescription>
            管理周期性 TCP 延迟探测目标与采样参数（历史保留 30 天）
          </CardDescription>
        </div>
        <Button
          type="button"
          size="sm"
          onClick={() => {
            setEditTarget(null)
            setDialogOpen(true)
          }}
        >
          <Plus />
          添加目标
        </Button>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        {/* Quick presets（空态由上方矩阵空状态卡片承载，有目标后再显示便于追加） */}
        {targets.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
            <span className="text-muted-foreground">一键添加常用目标：</span>
            {COMMON_PROBE_PRESETS.map((preset) => {
              const exists = existingAddrSet.has(preset.addr.toLowerCase())
              const busy = creatingAddr === preset.addr
              return (
                <Button
                  key={preset.addr}
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={exists || creatingAddr !== null}
                  onClick={() => void handleQuickAddPreset(preset)}
                >
                  {busy ? <Loader2 className="size-3 animate-spin" /> : null}
                  {preset.label}
                  {exists ? '（已存在）' : ''}
                </Button>
              )
            })}
          </div>
        )}

        {/* Interval & Count */}
        <form
          onSubmit={handleSaveSettings}
          className="flex flex-wrap items-end gap-3 rounded-[10px] border border-border bg-muted/40 p-4"
          noValidate
        >
          <div className="flex min-w-[160px] flex-1 flex-col gap-1.5">
            <Label htmlFor="ps-interval">探测间隔（秒，30–3600）</Label>
            <Input
              id="ps-interval"
              type="number"
              min={30}
              max={3600}
              className="tabular-mono"
              value={intervalStr}
              onChange={(e) => setIntervalStr(e.target.value)}
            />
          </div>
          <div className="flex min-w-[160px] flex-1 flex-col gap-1.5">
            <Label htmlFor="ps-count">每轮探测次数（1–10）</Label>
            <Input
              id="ps-count"
              type="number"
              min={1}
              max={10}
              className="tabular-mono"
              value={countStr}
              onChange={(e) => setCountStr(e.target.value)}
            />
          </div>
          <Button type="submit" size="sm" disabled={updateSettingsMut.isPending}>
            {updateSettingsMut.isPending ? '保存中...' : '保存探测设置'}
          </Button>
          {settingsErr && <p className="m-0 w-full text-[12px] text-destructive">{settingsErr}</p>}
        </form>

        {/* Targets Table */}
        {targetsQ.isLoading ? (
          <div className="flex flex-col gap-2">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : targetsQ.isError ? (
          <ErrorState
            title="加载探测目标失败"
            message={targetsQ.error instanceof Error ? targetsQ.error.message : '请稍后重试'}
            onRetry={() => void targetsQ.refetch()}
          />
        ) : (
          <>
            <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-[20%]">名称</TableHead>
                    <TableHead className="w-[12%] whitespace-nowrap">类型</TableHead>
                    <TableHead className="w-[34%]">目标地址</TableHead>
                    <TableHead className="w-[14%] whitespace-nowrap">状态</TableHead>
                    <TableHead className="w-[20%] whitespace-nowrap text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {targets.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                        暂无延迟探测目标，点击右上角「添加目标」开始监控线路质量
                      </TableCell>
                    </TableRow>
                  ) : (
                    targets.map((t) => (
                      <TableRow key={t.id}>
                        <TableCell className="font-semibold">
                          <span className="block truncate" title={t.name}>{t.name}</span>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant={t.kind === 'node' ? 'info' : 'default'}>
                            {t.kind === 'node' ? '节点' : '自定义'}
                          </Badge>
                        </TableCell>
                        <TableCell className="tabular-mono text-muted-foreground">
                          <span className="block truncate" title={t.addr}>{t.addr}</span>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <button
                            type="button"
                            role="switch"
                            aria-checked={t.enabled}
                            onClick={() => void handleToggleTarget(t)}
                            className={cn(
                              'relative inline-flex h-[20px] w-[34px] items-center rounded-full transition-colors cursor-pointer',
                              t.enabled ? 'bg-primary' : 'bg-border-strong',
                            )}
                          >
                            <span
                              className={cn(
                                'inline-block size-3.5 rounded-full bg-white shadow transition-transform',
                                t.enabled ? 'translate-x-[17px]' : 'translate-x-[3px]',
                              )}
                            />
                          </button>
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              type="button"
                              variant="outline"
                              size="xs"
                              onClick={() => {
                                setEditTarget(t)
                                setDialogOpen(true)
                              }}
                            >
                              编辑
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              aria-label="删除目标"
                              className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                              onClick={() => setDeleteTarget(t)}
                            >
                              <Trash2 className="size-3.5" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
            <div className="flex flex-col gap-2 md:hidden">
              {targets.length === 0 ? (
                <div className="rounded-[8px] border border-dashed border-border py-6 text-center text-[13px] text-muted-foreground">
                  暂无延迟探测目标
                </div>
              ) : (
                targets.map((t) => (
                  <div key={t.id} className="rounded-[8px] border border-border bg-muted/40 p-3 text-[12px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="min-w-0 truncate font-semibold text-foreground">{t.name}</span>
                      <Badge variant={t.kind === 'node' ? 'info' : 'default'} className="shrink-0">
                        {t.kind === 'node' ? '节点' : '自定义'}
                      </Badge>
                    </div>
                    <div className="tabular-mono mt-1 truncate text-muted-foreground">{t.addr}</div>
                    <div className="mt-2 flex items-center justify-between gap-2">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={t.enabled}
                        onClick={() => void handleToggleTarget(t)}
                        className={cn(
                          'relative inline-flex h-[20px] w-[34px] items-center rounded-full transition-colors cursor-pointer',
                          t.enabled ? 'bg-primary' : 'bg-border-strong',
                        )}
                      >
                        <span
                          className={cn(
                            'inline-block size-3.5 rounded-full bg-white shadow transition-transform',
                            t.enabled ? 'translate-x-[17px]' : 'translate-x-[3px]',
                          )}
                        />
                      </button>
                      <div className="inline-flex items-center gap-1">
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          onClick={() => {
                            setEditTarget(t)
                            setDialogOpen(true)
                          }}
                        >
                          编辑
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          aria-label="删除目标"
                          className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                          onClick={() => setDeleteTarget(t)}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </>
        )}
      </CardContent>

      <ProbeTargetDialog open={dialogOpen} onOpenChange={setDialogOpen} existing={editTarget} />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(v) => {
          if (!v) setDeleteTarget(null)
        }}
        title="删除探测目标"
        description={
          deleteTarget
            ? `确定删除探测目标「${deleteTarget.name}」（${deleteTarget.addr}）吗？关联历史探测记录将一并清理。`
            : ''
        }
        confirmLabel="确认删除"
        destructive
        loading={deleteTargetMut.isPending}
        onConfirm={() => void handleConfirmDelete()}
      />
    </Card>
  )
}
