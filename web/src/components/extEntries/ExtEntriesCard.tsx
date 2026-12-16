import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Check, Copy, Pencil, Plus, Power, Terminal, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  type ExtEntry,
  useDeleteExtEntry,
  useUpdateExtEntry,
} from '@/api/extEntries'
import { ApiError } from '@/api/http'
import {
  buildNftablesForwardScript,
  formatExtEntryPath,
  formatExtHostPort,
} from '@/lib/extEntries'
import { copyText } from '@/lib/clipboard'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ExtEntryFormDialog, type ExtEntryTargetContext } from './ExtEntryFormDialog'

export function ExtEntriesCard({
  entries,
  loading,
  target,
  unsupportedReason,
}: {
  entries: ExtEntry[]
  loading: boolean
  target: ExtEntryTargetContext
  unsupportedReason?: string
}) {
  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<ExtEntry | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<ExtEntry | null>(null)
  const [cmdEntry, setCmdEntry] = useState<ExtEntry | null>(null)
  const [copiedCmd, setCopiedCmd] = useState(false)

  const updateMut = useUpdateExtEntry()
  const deleteMut = useDeleteExtEntry()

  function openCreate() {
    setEditing(null)
    setFormOpen(true)
  }

  function openEdit(entry: ExtEntry) {
    setEditing(entry)
    setFormOpen(true)
  }

  async function handleToggle(entry: ExtEntry) {
    try {
      await updateMut.mutateAsync({
        id: entry.id,
        input: { enabled: !entry.enabled },
      })
      toast.success(entry.enabled ? '外部入口已停用' : '外部入口已启用')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '切换状态失败')
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return
    try {
      await deleteMut.mutateAsync(deleteTarget.id)
      toast.success('外部入口已删除')
      setDeleteTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除失败')
    }
  }

  const cmdInfo = cmdEntry
    ? buildNftablesForwardScript({
        extPort: cmdEntry.port,
        targetAddress: cmdEntry.target_node_address,
        targetRelayAddress: cmdEntry.target_node_relay_address,
        targetReportedIPv4: cmdEntry.target_node_reported_ipv4,
        targetReportedIPv6: cmdEntry.target_node_reported_ipv6,
        targetListenPort: cmdEntry.target_listen_port,
        targetPublicPort: cmdEntry.target_public_port,
        network: cmdEntry.target_network,
        portSpan: cmdEntry.port_span,
        isForwardTarget: Boolean(cmdEntry.forward_id),
      })
    : null

  async function handleCopyCmd() {
    if (!cmdInfo) return
    const ok = await copyText(cmdInfo.script)
    if (ok) {
      setCopiedCmd(true)
      toast.success('已复制 nftables 转发命令')
      setTimeout(() => setCopiedCmd(false), 1800)
    } else {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>外部入口（{entries.length}）</CardTitle>
            <CardDescription>
              {unsupportedReason
                ? unsupportedReason
                : '用没有安装 Agent 的外部服务器（如 nftables 端口转发）做入口时，每个外部入口会生成一条额外的订阅节点'}
            </CardDescription>
          </div>
          {!unsupportedReason && (
            <Button size="sm" variant="outline" onClick={openCreate}>
              <Plus className="size-3.5" />
              添加外部入口
            </Button>
          )}
        </CardHeader>

        {unsupportedReason ? null : loading ? (
          <CardContent className="flex flex-col gap-2">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </CardContent>
        ) : entries.length === 0 ? (
          <CardContent>
            <p className="py-4 text-center text-[13px] text-muted-foreground">
              用没有安装 Agent 的服务器（如 nftables 转发）做入口时，在这里添加
            </p>
          </CardContent>
        ) : (
          <>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>名称</TableHead>
                    <TableHead>外部地址:端口</TableHead>
                    <TableHead>访问路径</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>订阅节点</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {entries.map((entry) => (
                    <TableRow key={entry.id}>
                      <TableCell className="whitespace-nowrap font-medium">
                        <div className="flex flex-col">
                          <span>{entry.name}</span>
                          {entry.remark && (
                            <span className="text-[11px] font-normal text-muted-foreground">
                              {entry.remark}
                            </span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap tabular-mono text-[13px]">
                        {formatExtHostPort(entry.host, entry.port, entry.port_span)}
                      </TableCell>
                      <TableCell className="max-w-[320px] truncate text-[12px] text-muted-foreground" title={formatExtEntryPath(entry)}>
                        {formatExtEntryPath(entry)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {!entry.enabled ? (
                          <Badge variant="default" className="gap-1.5">
                            <StatusDot variant="muted" />
                            已停用
                          </Badge>
                        ) : !entry.effective_enabled ? (
                          <Badge variant="warning" className="gap-1.5">
                            <StatusDot variant="warning" />
                            目标已停用
                          </Badge>
                        ) : (
                          <Badge variant="success" className="gap-1.5">
                            <StatusDot variant="success" />
                            启用
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-[12px]">
                        {entry.sub_node_id > 0 ? (
                          <Link
                            to="/sub-nodes"
                            className="text-primary-ink hover:underline"
                          >
                            订阅节点 #{entry.sub_node_id}
                          </Link>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            title="查看转发命令"
                            aria-label={`查看 ${entry.name} 转发命令`}
                            onClick={() => {
                              setCopiedCmd(false)
                              setCmdEntry(entry)
                            }}
                          >
                            <Terminal className="size-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            title="编辑"
                            aria-label={`编辑 ${entry.name}`}
                            onClick={() => openEdit(entry)}
                          >
                            <Pencil className="size-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            title={entry.enabled ? '停用' : '启用'}
                            aria-label={entry.enabled ? `停用 ${entry.name}` : `启用 ${entry.name}`}
                            disabled={updateMut.isPending}
                            onClick={() => void handleToggle(entry)}
                          >
                            <Power className="size-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            title="删除"
                            aria-label={`删除 ${entry.name}`}
                            className="text-destructive hover:text-destructive"
                            onClick={() => setDeleteTarget(entry)}
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>

            <div className="flex flex-col gap-2.5 p-4 pt-0 md:hidden">
              {entries.map((entry) => (
                <div
                  key={entry.id}
                  className="flex flex-col gap-2 rounded-lg border border-border bg-card p-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[13.5px] font-semibold text-foreground">
                        {entry.name}
                      </div>
                      <div className="mt-0.5 break-all tabular-mono text-[12.5px] text-foreground-secondary">
                        {formatExtHostPort(entry.host, entry.port, entry.port_span)}
                      </div>
                    </div>
                    {!entry.enabled ? (
                      <Badge variant="default" className="shrink-0 gap-1.5">
                        <StatusDot variant="muted" />
                        已停用
                      </Badge>
                    ) : !entry.effective_enabled ? (
                      <Badge variant="warning" className="shrink-0 gap-1.5">
                        <StatusDot variant="warning" />
                        目标已停用
                      </Badge>
                    ) : (
                      <Badge variant="success" className="shrink-0 gap-1.5">
                        <StatusDot variant="success" />
                        启用
                      </Badge>
                    )}
                  </div>

                  <div className="break-all text-[12px] text-muted-foreground">
                    {formatExtEntryPath(entry)}
                  </div>

                  {entry.remark && (
                    <div className="text-[11.5px] text-muted-foreground">{entry.remark}</div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-2">
                    {entry.sub_node_id > 0 ? (
                      <Link
                        to="/sub-nodes"
                        className="text-[12px] text-primary-ink hover:underline"
                      >
                        订阅节点 #{entry.sub_node_id}
                      </Link>
                    ) : (
                      <span className="text-[12px] text-muted-foreground">—</span>
                    )}
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        size="xs"
                        variant="outline"
                        onClick={() => {
                          setCopiedCmd(false)
                          setCmdEntry(entry)
                        }}
                      >
                        命令
                      </Button>
                      <Button size="xs" variant="outline" onClick={() => openEdit(entry)}>
                        编辑
                      </Button>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={updateMut.isPending}
                        onClick={() => void handleToggle(entry)}
                      >
                        {entry.enabled ? '停用' : '启用'}
                      </Button>
                      <Button
                        size="xs"
                        variant="destructive-outline"
                        onClick={() => setDeleteTarget(entry)}
                      >
                        删除
                      </Button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </Card>

      <ExtEntryFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        target={target}
        editing={editing}
      />

      <Dialog
        open={Boolean(cmdEntry)}
        onOpenChange={(o) => !o && setCmdEntry(null)}
        title={`转发命令：${cmdEntry?.name ?? ''}`}
        description="在外部服务器上执行以下 nftables 命令，将流量转发至目标服务器。"
        wide
        footer={
          <>
            <Button variant="outline" onClick={() => setCmdEntry(null)}>
              关闭
            </Button>
            <Button variant="default" onClick={() => void handleCopyCmd()}>
              {copiedCmd ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
              {copiedCmd ? '已复制' : '复制命令'}
            </Button>
          </>
        }
      >
        {cmdInfo && (
          <div className="flex flex-col gap-3">
            {cmdInfo.addressHint && (
              <p
                className={`rounded-md border px-3 py-2 text-[12px] ${
                  cmdInfo.addressUncertain
                    ? 'border-warning-border bg-warning-soft text-warning'
                    : 'border-border bg-muted/40 text-muted-foreground'
                }`}
              >
                {cmdInfo.addressHint}
              </p>
            )}
            {cmdInfo.publicPortNote && (
              <p className="text-[12px] text-muted-foreground">{cmdInfo.publicPortNote}</p>
            )}
            <pre className="max-h-72 overflow-auto rounded-md border border-border bg-muted/60 p-3 text-[12px] leading-relaxed tabular-mono text-foreground">
              {cmdInfo.script}
            </pre>
          </div>
        )}
      </Dialog>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
        title="删除外部入口"
        description={`确定要删除外部入口「${deleteTarget?.name ?? ''}」吗？对应的订阅节点和套餐分配也会一并移除，无法撤销。`}
        confirmLabel="确认删除"
        destructive
        loading={deleteMut.isPending}
        onConfirm={() => void handleDelete()}
      />
    </>
  )
}
