import { useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Inbox, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { useAllInbounds, useDeleteInbound } from '@/api/inbounds'
import { ApiError } from '@/api/http'
import type { Inbound } from '@/api/types'
import {
  formatInboundListen,
  getInboundLayerTags,
  isCertExpiringSoon,
  PROTOCOL_LIST,
  summarizeInboundSettings,
} from '@/lib/protocols'
import { Button } from '@/components/ui/button'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { InboundFormDialog } from '@/components/InboundFormDialog'

interface AggregatedInbound extends Inbound {
  nodeName: string
}

export function InboundsPage() {
  const [filterNode, setFilterNode] = useState('all')
  const [filterProto, setFilterProto] = useState('all')
  const [viewMode, setViewMode] = useState<'flat' | 'grouped'>('flat')
  const [formOpen, setFormOpen] = useState(false)
  const [editId, setEditId] = useState<number | null>(null)
  const [defaultNodeId, setDefaultNodeId] = useState<number | undefined>(undefined)
  const [deleteTarget, setDeleteTarget] = useState<AggregatedInbound | null>(null)

  const nodesQ = useNodes()
  const usersQ = useUsers()
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const userNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const u of usersQ.data?.users ?? []) m.set(u.id, u.name)
    return m
  }, [usersQ.data?.users])
  const deleteMut = useDeleteInbound()

  const queryParams = useMemo(
    () => ({
      node_id: filterNode !== 'all' ? Number(filterNode) : undefined,
      protocol: filterProto !== 'all' ? filterProto : undefined,
    }),
    [filterNode, filterProto],
  )
  const inboundsQ = useAllInbounds(queryParams)

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const isLoading = nodesQ.isLoading || inboundsQ.isLoading
  const hasFilter = filterNode !== 'all' || filterProto !== 'all'

  const filtered = useMemo<AggregatedInbound[]>(() => {
    const list = inboundsQ.data?.inbounds ?? []
    return list.map((ib) => ({
      ...ib,
      nodeName: ib.node_name || nodeNameMap.get(ib.node_id) || `节点 #${ib.node_id}`,
    }))
  }, [inboundsQ.data?.inbounds, nodeNameMap])

  const groupedByNode = useMemo(() => {
    const map = new Map<number, { nodeId: number; nodeName: string; items: AggregatedInbound[] }>()
    for (const ib of filtered) {
      const g = map.get(ib.node_id) ?? { nodeId: ib.node_id, nodeName: ib.nodeName, items: [] }
      g.items.push(ib)
      map.set(ib.node_id, g)
    }
    return Array.from(map.values())
  }, [filtered])

  const openCreate = (nodeId?: number) => {
    setEditId(null)
    setDefaultNodeId(nodeId)
    setFormOpen(true)
  }

  const openEdit = (id: number) => {
    setEditId(id)
    setDefaultNodeId(undefined)
    setFormOpen(true)
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      await deleteMut.mutateAsync({ id: deleteTarget.id, nodeId: deleteTarget.node_id })
      toast.success(`已删除入站「${deleteTarget.tag}」`)
      setDeleteTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除入站失败')
    }
  }

  const renderTable = (items: AggregatedInbound[], hideNodeCol = false) => (
    <>
      <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>入站标识</TableHead>
              {!hideNodeCol && <TableHead>所属节点</TableHead>}
              <TableHead>协议</TableHead>
              <TableHead>端口 / 监听</TableHead>
              <TableHead>关键参数</TableHead>
              <TableHead>用户范围</TableHead>
              <TableHead>访问日志</TableHead>
              <TableHead className="text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={hideNodeCol ? 7 : 8} className="py-10 text-center text-muted-foreground">
                  没有匹配的入站配置
                </TableCell>
              </TableRow>
            ) : (
              items.map((ib) => {
                const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
                const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
                const userPorts = (ib.user_ports ?? []).map((it) => ({
                  label: it.user_name || userNameMap.get(it.user_id) || `#${it.user_id}`,
                  port: it.port,
                }))
                const certWarn = Boolean(
                  ib.cert_info && isCertExpiringSoon(ib.cert_info.not_after),
                )
                return (
                  <TableRow key={ib.id}>
                    <TableCell className="tabular-mono whitespace-nowrap font-semibold">
                      {ib.tag}
                      {!ib.enabled && (
                        <Badge className="ml-2 font-sans text-[11px]">已停用</Badge>
                      )}
                    </TableCell>
                    {!hideNodeCol && (
                      <TableCell className="whitespace-nowrap">
                        <Link
                          to="/nodes/$nodeId"
                          params={{ nodeId: String(ib.node_id) }}
                          className="text-primary-ink hover:underline"
                        >
                          {ib.nodeName}
                        </Link>
                      </TableCell>
                    )}
                    <TableCell className="whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <ProtocolBadge protocol={ib.protocol} />
                        {layerTags.map((t) => (
                          <Badge key={t} className="text-[11px]">
                            {t}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <div className="tabular-mono font-semibold">{listen.primary}</div>
                      <div className="text-[11px] text-muted-foreground">{listen.sub}</div>
                      {userPorts.length > 0 && (
                        <div className="tabular-mono mt-1 flex flex-wrap gap-1">
                          {userPorts.slice(0, 3).map((up) => (
                            <span
                              key={`${up.label}-${up.port}`}
                              className="rounded border border-border bg-muted px-1 py-0.5 text-[10px] text-foreground-secondary"
                            >
                              {up.label}→{up.port}
                            </span>
                          ))}
                          {userPorts.length > 3 && (
                            <span className="text-[10px] text-muted-foreground">+{userPorts.length - 3}</span>
                          )}
                        </div>
                      )}
                    </TableCell>
                    <TableCell
                      className={
                        certWarn
                          ? 'whitespace-nowrap font-medium text-warning'
                          : 'whitespace-nowrap text-muted-foreground'
                      }
                    >
                      {summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info)}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {ib.all_users ? '全部用户' : `${ib.user_ids.length} 名指定用户`}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {ib.access_log ? (
                        <Badge variant="info">开启</Badge>
                      ) : (
                        <span className="text-muted-foreground">关闭</span>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button variant="outline" size="xs" onClick={() => openEdit(ib.id)}>
                          编辑
                        </Button>
                        <Button
                          variant="destructive-outline"
                          size="icon-sm"
                          aria-label="删除入站"
                          onClick={() => setDeleteTarget(ib)}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })
            )}
          </TableBody>
        </Table>
      </div>

      <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
        {items.map((ib) => {
          const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings)
          const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
          return (
            <div
              key={ib.id}
              onClick={() => openEdit(ib.id)}
              className="flex flex-col gap-2 rounded-[10px] border border-border bg-card p-3 cursor-pointer"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <strong className="tabular-mono text-[13px]">{ib.tag}</strong>
                <div className="flex items-center gap-1">
                  <ProtocolBadge protocol={ib.protocol} />
                  {layerTags.map((t) => (
                    <Badge key={t} className="text-[10px]">
                      {t}
                    </Badge>
                  ))}
                </div>
              </div>
              <div className="flex items-center justify-between text-[12px] text-muted-foreground">
                <span>
                  {ib.nodeName} · {summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info)}
                </span>
                <span className="tabular-mono">{listen.primary}</span>
              </div>
            </div>
          )
        })}
      </div>
    </>
  )

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">入站配置</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            管理各节点协议监听、用户授权与访问日志
          </p>
        </div>
        <Button variant="default" disabled={nodes.length === 0} onClick={() => openCreate()}>
          <Plus />
          新建入站
        </Button>
      </div>

      {isLoading ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-8 w-64" />
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-11 w-full" />
            ))}
          </CardContent>
        </Card>
      ) : nodesQ.isError || inboundsQ.isError ? (
        <ErrorState
          title="加载入站配置失败"
          message={
            (inboundsQ.error instanceof Error && inboundsQ.error.message) ||
            (nodesQ.error instanceof Error && nodesQ.error.message) ||
            '请稍后重试'
          }
          onRetry={() => {
            void nodesQ.refetch()
            void inboundsQ.refetch()
          }}
        />
      ) : nodes.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Inbox />}
              title="还没有接入任何节点"
              description="请先在节点管理页面创建节点，再为其配置入站监听。"
              action={
                <Link
                  to="/nodes"
                  className="inline-flex h-[34px] items-center rounded-[6px] bg-primary px-3.5 text-[13px] font-medium text-primary-foreground no-underline hover:bg-primary-hover"
                >
                  前往节点管理
                </Link>
              }
            />
          </CardContent>
        </Card>
      ) : !hasFilter && filtered.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Inbox />}
              title="还没有配置任何入站"
              description="支持 VLESS + Reality、SS2022 与 Socks5，创建后自动下发至对应节点。"
              action={
                <Button variant="default" onClick={() => openCreate()}>
                  <Plus />
                  新建第一个入站
                </Button>
              }
            />
          </CardContent>
        </Card>
      ) : (
        <>
          <Card>
            <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3 md:px-5">
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  value={filterNode}
                  onChange={setFilterNode}
                  options={[
                    { value: 'all', label: '全部节点' },
                    ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
                  ]}
                  ariaLabel="按节点筛选"
                />
                <Select
                  value={filterProto}
                  onChange={setFilterProto}
                  options={[
                    { value: 'all', label: '全部协议' },
                    ...PROTOCOL_LIST.map((p) => ({
                      value: p.id,
                      label: p.label,
                      dot: p.color,
                    })),
                  ]}
                  ariaLabel="按协议筛选"
                />
                <SegmentedControl
                  value={viewMode}
                  onChange={setViewMode}
                  items={[
                    { value: 'flat', label: '列表' },
                    { value: 'grouped', label: '按节点分组' },
                  ]}
                />
              </div>
              <span className="tabular-mono text-[12px] text-muted-foreground">
                共 {filtered.length} 个入站
              </span>
            </div>

            {viewMode === 'flat' && renderTable(filtered)}
          </Card>

          {viewMode === 'grouped' && (
            <div className="flex flex-col gap-4">
              {groupedByNode.length === 0 ? (
                <Card>
                  <CardContent className="py-10 text-center text-[13px] text-muted-foreground">
                    没有匹配的入站配置
                  </CardContent>
                </Card>
              ) : (
                groupedByNode.map((g) => (
                  <Card key={g.nodeId}>
                    <CardHeader>
                      <div className="flex items-center gap-2">
                        <CardTitle>{g.nodeName}</CardTitle>
                        <Badge>{g.items.length} 个入站</Badge>
                      </div>
                      <Button variant="outline" size="xs" onClick={() => openCreate(g.nodeId)}>
                        <Plus />
                        添加入站
                      </Button>
                    </CardHeader>
                    {renderTable(g.items, true)}
                  </Card>
                ))
              )}
            </div>
          )}
        </>
      )}

      <InboundFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        editId={editId}
        defaultNodeId={defaultNodeId}
      />

      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title="删除入站"
        description={`确定删除节点「${deleteTarget?.nodeName ?? ''}」上的入站「${deleteTarget?.tag ?? ''}」吗？保存后节点将停止该端口监听。`}
        confirmLabel="确认删除"
        loading={deleteMut.isPending}
        onConfirm={() => void handleDelete()}
      />
    </div>
  )
}
