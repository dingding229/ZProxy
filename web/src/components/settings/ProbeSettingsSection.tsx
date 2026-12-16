import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { Loader2, Pencil, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  COMMON_PROBE_PRESETS,
  useCreateProbeTarget,
  useDeleteProbeTarget,
  useProbeSettings,
  useProbeTargets,
  useUpdateProbeSettings,
  useUpdateProbeTarget,
  type ProbeTarget,
} from '@/api/probes'
import { ApiError } from '@/api/http'
import { canonicalizeProbeAddr } from '@/lib/probeTargets'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ProbeTargetDialog } from './ProbeTargetDialog'

export { ProbeTargetDialog }

export function ProbeSettingsSection({ hideAddButton = false }: { hideAddButton?: boolean } = {}) {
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

  const serverSnap = useMemo(() => {
    if (!settingsQ.data) return null
    return {
      intervalStr: String(settingsQ.data.interval_sec || 60),
      countStr: String(settingsQ.data.count || 5),
    }
  }, [settingsQ.data])

  const isDirty = Boolean(
    serverSnap && (intervalStr !== serverSnap.intervalStr || countStr !== serverSnap.countStr),
  )

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  const syncFromServer = useCallback((s: NonNullable<typeof serverSnap>) => {
    setIntervalStr(s.intervalStr)
    setCountStr(s.countStr)
    setSettingsErr('')
  }, [])

  useEffect(() => {
    if (!serverSnap) return
    if (!initializedRef.current || !dirtyRef.current) {
      initializedRef.current = true
      syncFromServer(serverSnap)
    }
  }, [serverSnap, syncFromServer])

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
      setIntervalStr(String(iv))
      setCountStr(String(cnt))
      toast.success('延迟探测参数已保存并下发至所有服务器')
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
    () => new Set(targets.map((t) => canonicalizeProbeAddr(t.addr))),
    [targets],
  )

  const handleQuickAddPreset = async (preset: (typeof COMMON_PROBE_PRESETS)[number]) => {
    if (existingAddrSet.has(canonicalizeProbeAddr(preset.addr))) {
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
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>探测目标与参数</span>
            {isDirty && <Badge variant="warning">有未保存修改</Badge>}
          </CardTitle>
          <CardDescription>
            管理周期性 TCPing 探测地址与采样参数（历史保留 30 天）
          </CardDescription>
        </div>
        {!hideAddButton && (
          <Button
            variant="default"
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
        )}
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        {/* Quick presets（空态由上方矩阵空状态卡片承载，有目标后再显示便于追加） */}
        {targets.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
            <span className="text-muted-foreground">一键添加常用目标：</span>
            {COMMON_PROBE_PRESETS.map((preset) => {
              const exists = existingAddrSet.has(canonicalizeProbeAddr(preset.addr))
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
          <div className="flex items-center gap-2">
            {isDirty && serverSnap && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={updateSettingsMut.isPending}
                onClick={() => syncFromServer(serverSnap)}
              >
                撤销
              </Button>
            )}
            <Button
              variant="default"
              type="submit"
              size="sm"
              disabled={!isDirty || updateSettingsMut.isPending}
            >
              {updateSettingsMut.isPending ? '保存中…' : '保存'}
            </Button>
          </div>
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
                        暂无 TCPing 探测目标，点击「添加探测目标」开始监控线路质量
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
                            {t.kind === 'node' ? '服务器' : '自定义'}
                          </Badge>
                        </TableCell>
                        <TableCell className="tabular-mono text-muted-foreground">
                          <span className="block truncate" title={t.addr}>{t.addr}</span>
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Switch
                            checked={t.enabled}
                            onChange={() => void handleToggleTarget(t)}
                            ariaLabel={`切换 ${t.name} 启用状态`}
                          />
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              title="编辑目标"
                              aria-label="编辑目标"
                              onClick={() => {
                                setEditTarget(t)
                                setDialogOpen(true)
                              }}
                            >
                              <Pencil className="size-3.5" />
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              title="删除目标"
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
                  暂无 TCPing 探测目标
                </div>
              ) : (
                targets.map((t) => (
                  <div key={t.id} className="rounded-[8px] border border-border bg-muted/40 p-3 text-[12px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="min-w-0 truncate font-semibold text-foreground">{t.name}</span>
                      <Badge variant={t.kind === 'node' ? 'info' : 'default'} className="shrink-0">
                        {t.kind === 'node' ? '服务器' : '自定义'}
                      </Badge>
                    </div>
                    <div className="tabular-mono mt-1 truncate text-muted-foreground">{t.addr}</div>
                    <div className="mt-2 flex items-center justify-between gap-2">
                      <Switch
                        checked={t.enabled}
                        onChange={() => void handleToggleTarget(t)}
                        ariaLabel={`切换 ${t.name} 启用状态`}
                      />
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
