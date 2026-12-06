import { useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  KeyRound,
  Pencil,
  Power,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import { ApiError, api, type NodeItem, type ResetTokenResponse } from '@/lib/api'
import { zodResolver } from '@/lib/form'
import { formatBytes, formatFullTime, formatPct, formatRate, formatRelativeTime, formatUptime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Progress } from '@/components/ui/progress'
import { TokenReveal } from '@/components/TokenReveal'

const editSchema = z.object({
  name: z.string().trim().min(1, '请输入节点名称'),
  address: z.string().trim().min(1, '请输入节点地址'),
})
type EditValues = z.infer<typeof editSchema>

function EditNodeDialog({
  node,
  open,
  onOpenChange,
}: {
  node: NodeItem
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const qc = useQueryClient()
  const {
    register,
    handleSubmit,
    setError,
    formState: { errors, isSubmitting },
  } = useForm<EditValues>({
    resolver: zodResolver(editSchema),
    values: { name: node.name, address: node.address },
  })

  const onSubmit = async (values: EditValues) => {
    try {
      await api.updateNode(node.id, { name: values.name, address: values.address })
      void qc.invalidateQueries({ queryKey: ['node', node.id] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      toast.success('节点已更新')
      onOpenChange(false)
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setError('name', { message: '节点名称已存在' })
        return
      }
      toast.error(err instanceof Error ? err.message : '更新失败')
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="编辑节点">
      <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="en-name">节点名称</Label>
          <Input id="en-name" {...register('name')} />
          {errors.name && <p className="text-xs text-destructive">{errors.name.message}</p>}
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="en-addr">节点地址</Label>
          <Input id="en-addr" {...register('address')} />
          {errors.address && <p className="text-xs text-destructive">{errors.address.message}</p>}
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? '保存中...' : '保存'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

function InfoRow({ label, value, title }: { label: string; value: string; title?: string }) {
  return (
    <div className="flex items-start justify-between gap-4 py-1.5 text-sm border-b last:border-b-0">
      <span className="text-muted-foreground shrink-0">{label}</span>
      <span className="font-mono text-right break-all" title={title}>
        {value}
      </span>
    </div>
  )
}

export function NodeDetailPage({ nodeId }: { nodeId: number }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [editOpen, setEditOpen] = useState(false)
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false)
  const [resetResult, setResetResult] = useState<ResetTokenResponse | null>(null)
  const [resetting, setResetting] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [deleteConfirmName, setDeleteConfirmName] = useState('')
  const [deleting, setDeleting] = useState(false)
  const [toggling, setToggling] = useState(false)

  const nodeQuery = useQuery({
    queryKey: ['node', nodeId],
    queryFn: () => api.getNode(nodeId),
    refetchInterval: 5000,
  })

  const statusQuery = useQuery({
    queryKey: ['node', nodeId, 'status'],
    queryFn: () => api.getNodeStatus(nodeId),
    refetchInterval: 5000,
  })

  if (nodeQuery.isLoading) {
    return <div className="py-12 text-center text-sm text-muted-foreground">正在加载节点详情...</div>
  }

  if (nodeQuery.isError || !nodeQuery.data) {
    return (
      <div className="space-y-4">
        <Link to="/nodes" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
          <ArrowLeft className="h-4 w-4" />
          返回节点列表
        </Link>
        <Card>
          <CardContent className="py-10 text-center text-sm text-destructive">
            {nodeQuery.error instanceof Error ? nodeQuery.error.message : '节点不存在'}
          </CardContent>
        </Card>
      </div>
    )
  }

  const node = nodeQuery.data
  const status = statusQuery.data
  const hb = status?.heartbeat ?? node.status
  const cfgRes = status?.config_result ?? null
  const sys = node.sysinfo ?? {}

  const handleToggleEnabled = async () => {
    setToggling(true)
    try {
      await api.updateNode(node.id, { enabled: !node.enabled })
      void qc.invalidateQueries({ queryKey: ['node', node.id] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      toast.success(node.enabled ? '节点已停用并断开连接' : '节点已启用')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '操作失败')
    } finally {
      setToggling(false)
    }
  }

  const handleConfirmResetToken = async () => {
    setResetting(true)
    try {
      const res = await api.resetNodeToken(node.id)
      setResetConfirmOpen(false)
      setResetResult(res)
      void qc.invalidateQueries({ queryKey: ['node', node.id] })
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      toast.success('节点令牌已重置，旧连接已断开')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重置令牌失败')
    } finally {
      setResetting(false)
    }
  }

  const handleConfirmDelete = async () => {
    setDeleting(true)
    try {
      await api.deleteNode(node.id)
      void qc.invalidateQueries({ queryKey: ['nodes'] })
      toast.success(`节点 ${node.name} 已删除`)
      void navigate({ to: '/nodes', replace: true })
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '删除节点失败')
    } finally {
      setDeleting(false)
    }
  }

  return (
    <div className="space-y-6">
      {/* 顶部标题与操作 */}
      <div className="space-y-3">
        <Link to="/nodes" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
          <ArrowLeft className="h-4 w-4" />
          返回节点列表
        </Link>

        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-2xl font-bold tracking-tight">{node.name}</h1>
              <Badge variant={node.online ? 'success' : 'secondary'}>
                {node.online ? '在线' : '离线'}
              </Badge>
              {!node.enabled && <Badge variant="secondary">已停用</Badge>}
            </div>
            <p className="text-sm text-muted-foreground font-mono">
              {node.address} · 版本 {node.agent_version || '未知'} · 配置 r{node.applied_rev}/r{node.revision}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => setEditOpen(true)}>
              <Pencil className="h-4 w-4" />
              编辑
            </Button>
            <Button variant="outline" size="sm" onClick={() => void handleToggleEnabled()} disabled={toggling}>
              <Power className="h-4 w-4" />
              {node.enabled ? '停用' : '启用'}
            </Button>
            <Button variant="outline" size="sm" onClick={() => setResetConfirmOpen(true)}>
              <KeyRound className="h-4 w-4" />
              重置令牌
            </Button>
            <Button
              variant="destructive"
              size="sm"
              onClick={() => {
                setDeleteConfirmName('')
                setDeleteOpen(true)
              }}
            >
              <Trash2 className="h-4 w-4" />
              删除
            </Button>
          </div>
        </div>
      </div>

      {/* 系统信息 + 心跳指标 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">系统信息</CardTitle>
            <CardDescription>Agent 握手时上报的主机硬件与系统规格</CardDescription>
          </CardHeader>
          <CardContent>
            <InfoRow label="主机名" value={sys.hostname || '-'} />
            <InfoRow label="操作系统" value={sys.os || '-'} />
            <InfoRow label="内核版本" value={sys.kernel || '-'} />
            <InfoRow label="架构" value={sys.arch || '-'} />
            <InfoRow label="CPU 型号" value={sys.cpu_model || '-'} />
            <InfoRow label="CPU 核心" value={sys.cpu_cores ? `${sys.cpu_cores} 核` : '-'} />
            <InfoRow label="内存总量" value={sys.mem_total ? formatBytes(sys.mem_total) : '-'} />
            <InfoRow label="磁盘总量 (/)" value={sys.disk_total ? formatBytes(sys.disk_total) : '-'} />
            <InfoRow
              label="开机时间"
              value={sys.boot_time ? formatRelativeTime(sys.boot_time) : '-'}
              title={sys.boot_time ? formatFullTime(sys.boot_time) : undefined}
            />
            <InfoRow
              label="最后在线"
              value={node.last_seen_at ? formatRelativeTime(node.last_seen_at) : '从未'}
              title={node.last_seen_at ? formatFullTime(node.last_seen_at) : undefined}
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">最近一次心跳指标</CardTitle>
            <CardDescription>
              {hb ? (
                <span title={formatFullTime(hb.time)}>上报于 {formatRelativeTime(hb.time)}</span>
              ) : (
                '暂未收到心跳数据'
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {hb ? (
              <>
                <div className="space-y-2.5">
                  <div className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="text-muted-foreground">CPU 使用率</span>
                      <span className="font-mono">{hb.cpu_pct.toFixed(1)}%</span>
                    </div>
                    <Progress value={hb.cpu_pct} />
                  </div>
                  <div className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="text-muted-foreground">内存使用</span>
                      <span className="font-mono">
                        {formatBytes(hb.mem_used)} / {formatBytes(hb.mem_total)} ({formatPct(hb.mem_used, hb.mem_total).toFixed(1)}%)
                      </span>
                    </div>
                    <Progress value={formatPct(hb.mem_used, hb.mem_total)} />
                  </div>
                  <div className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="text-muted-foreground">磁盘使用 (/)</span>
                      <span className="font-mono">
                        {formatBytes(hb.disk_used)} / {formatBytes(hb.disk_total)} ({formatPct(hb.disk_used, hb.disk_total).toFixed(1)}%)
                      </span>
                    </div>
                    <Progress value={formatPct(hb.disk_used, hb.disk_total)} />
                  </div>
                </div>

                <div>
                  <InfoRow label="系统负载 (1/5/15m)" value={`${hb.load1.toFixed(2)} / ${hb.load5.toFixed(2)} / ${hb.load15.toFixed(2)}`} />
                  <InfoRow label="实时上行速率" value={formatRate(hb.net_tx_bps)} />
                  <InfoRow label="实时下行速率" value={formatRate(hb.net_rx_bps)} />
                  <InfoRow label="网卡累计上行" value={formatBytes(hb.net_tx_total)} />
                  <InfoRow label="网卡累计下行" value={formatBytes(hb.net_rx_total)} />
                  <InfoRow label="开机时长" value={formatUptime(hb.uptime)} />
                  <InfoRow label="活跃代理连接" value={String(hb.proxy_conns)} />
                  <InfoRow label="心跳配置版本" value={`r${hb.revision}`} />
                </div>
              </>
            ) : (
              <p className="py-8 text-center text-sm text-muted-foreground">等待 Agent 上报心跳...</p>
            )}
          </CardContent>
        </Card>
      </div>

      {/* 最近一次 config.result */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base">最近一次配置应用结果（config.result）</CardTitle>
              <CardDescription>Agent 应用主控下发配置后的反馈</CardDescription>
            </div>
            {cfgRes && (
              <Badge variant={cfgRes.ok ? 'success' : 'danger'}>
                {cfgRes.ok ? (
                  <>
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    应用成功 (r{cfgRes.revision})
                  </>
                ) : (
                  <>
                    <AlertCircle className="h-3.5 w-3.5" />
                    应用出错 (r{cfgRes.revision})
                  </>
                )}
              </Badge>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {!cfgRes ? (
            <p className="text-sm text-muted-foreground">尚无配置应用记录。</p>
          ) : cfgRes.ok && (!cfgRes.errors || cfgRes.errors.length === 0) ? (
            <p className="text-sm text-emerald-700 dark:text-emerald-400">
              配置版本 r{cfgRes.revision} 已成功应用，无入站错误。
            </p>
          ) : (
            <div className="space-y-2">
              {(cfgRes.errors ?? []).map((item, idx) => (
                <div
                  key={`${item.tag}-${idx}`}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm"
                >
                  <span className="font-mono font-medium">{item.tag}</span>
                  <span className="text-destructive">{item.error}</span>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 编辑对话框 */}
      <EditNodeDialog node={node} open={editOpen} onOpenChange={setEditOpen} />

      {/* 重置令牌二次确认 */}
      <Dialog
        open={resetConfirmOpen}
        onOpenChange={setResetConfirmOpen}
        title="确认重置节点令牌？"
        description={`重置后节点「${node.name}」的旧令牌将立即失效，当前在线的 Agent 连接会被踢掉。`}
      >
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="outline" onClick={() => setResetConfirmOpen(false)}>
            取消
          </Button>
          <Button variant="destructive" onClick={() => void handleConfirmResetToken()} disabled={resetting}>
            {resetting ? '重置中...' : '确认重置'}
          </Button>
        </div>
      </Dialog>

      {/* 重置后的新令牌展示 */}
      <Dialog
        open={resetResult !== null}
        onOpenChange={(open) => {
          if (!open) setResetResult(null)
        }}
        title={`节点「${node.name}」令牌已重置`}
      >
        {resetResult && (
          <TokenReveal
            token={resetResult.token}
            installCommand={resetResult.install_command}
            onDone={() => setResetResult(null)}
          />
        )}
      </Dialog>

      {/* 删除节点确认（需输入节点名） */}
      <Dialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title="删除节点"
        description="此操作不可恢复，节点及其关联入站将被永久删除，且在线 Agent 会立即断开。"
      >
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="del-confirm">
              请输入节点名称 <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{node.name}</code> 以确认删除
            </Label>
            <Input
              id="del-confirm"
              value={deleteConfirmName}
              onChange={(e) => setDeleteConfirmName(e.target.value)}
              placeholder={node.name}
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setDeleteOpen(false)}>
              取消
            </Button>
            <Button
              variant="destructive"
              disabled={deleteConfirmName !== node.name || deleting}
              onClick={() => void handleConfirmDelete()}
            >
              {deleting ? '删除中...' : '永久删除'}
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  )
}
