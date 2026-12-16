import { useEffect, useMemo, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, GitFork, Info, RefreshCw, Search, ShieldBan } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useUsers } from '@/api/users'
import { useAllInbounds } from '@/api/inbounds'
import { connKeys, EMPTY_CONN_DEST_HINT, killNodeConns, useAllConns } from '@/api/conns'
import { ApiError } from '@/api/http'
import type { AggregatedConn } from '@/api/types'
import { fmtBytes, fmtDuration } from '@/lib/format'
import { formatConnUserDisplay, FORWARD_CONN_TOOLTIP } from '@/lib/inboundOrder'
import { extractIPHost } from '@/lib/ipBlockUtils'
import { getInboundDisplayName, getProtocolMeta } from '@/lib/protocols'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { EllipsisCell, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import { SlowLoadHint } from '@/components/ui/slow-load-hint'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Tooltip } from '@/components/ui/tooltip'
import { IpWithGeo } from '@/components/IpWithGeo'
import { IPBlockAddDialog } from '@/components/ipblocks/IPBlockAddDialog'
import { useUrlParam, useUrlSearchParam } from '@/lib/useUrlParams'

interface DisplayConn extends AggregatedConn {
  nodeName: string
  inboundName: string
  protocol?: string
  key: string
}

const CONN_PAGE_SIZE = 50

export function ConnectionsPage() {
  const qc = useQueryClient()
  const [filterNode, setFilterNode] = useUrlParam('node', 'all')
  const [filterUser, setFilterUser] = useUrlParam('user', 'all')
  const [hideFwdParam, setHideFwdParam] = useUrlParam('hide_fwd', '0')
  const hideFwd = hideFwdParam === '1'
  const [search, setSearch, searchIme] = useUrlSearchParam('q')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [confirmKill, setConfirmKill] = useState<{
    title: string
    desc: string
    targets: DisplayConn[]
  } | null>(null)
  const [killing, setKilling] = useState(false)
  const [blockSourceIP, setBlockSourceIP] = useState<string | null>(null)

  const nodesQ = useNodes()
  const usersQ = useUsers()
  const inboundsQ = useAllInbounds()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const onlineNodes = useMemo(() => nodes.filter((n) => n.online), [nodes])
  const users = useMemo(() => usersQ.data?.users ?? [], [usersQ.data?.users])

  useEffect(() => {
    if (filterNode === 'all' || !nodesQ.data) return
    const nid = Number(filterNode)
    if (!Number.isInteger(nid) || !nodes.some((n) => n.id === nid)) {
      setFilterNode('all')
    }
  }, [filterNode, nodes, nodesQ.data, setFilterNode])

  useEffect(() => {
    if (filterUser === 'all' || !usersQ.data) return
    const uid = Number(filterUser)
    if (!Number.isInteger(uid) || !users.some((u) => u.id === uid)) {
      setFilterUser('all')
    }
  }, [filterUser, users, usersQ.data, setFilterUser])

  const inboundMetaMap = useMemo(() => {
    const m = new Map<string, { protocol: string; name: string }>()
    for (const ib of inboundsQ.data?.inbounds ?? []) {
      m.set(`${ib.node_id}:${ib.tag}`, {
        protocol: ib.protocol,
        name: getInboundDisplayName(ib),
      })
    }
    return m
  }, [inboundsQ.data?.inbounds])

  const nodeNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const n of nodes) m.set(n.id, n.name)
    return m
  }, [nodes])

  const userNameMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const u of users) m.set(u.id, u.name)
    return m
  }, [users])

  const connParams = useMemo(
    () => ({
      node_id: filterNode !== 'all' ? Number(filterNode) : undefined,
      user_id: filterUser !== 'all' ? Number(filterUser) : undefined,
    }),
    [filterNode, filterUser],
  )
  const connsQ = useAllConns(connParams)

  const isLoading = nodesQ.isLoading || connsQ.isLoading
  const isFetching = connsQ.isFetching

  const partialNodeNames = useMemo(() => {
    const ids = connsQ.data?.partial_nodes ?? []
    return ids.map((id) => nodeNameMap.get(id) ?? `服务器 #${id}`)
  }, [connsQ.data?.partial_nodes, nodeNameMap])

  const allConns = useMemo<DisplayConn[]>(() => {
    const list = connsQ.data?.conns ?? []
    return list.map((c) => {
      const meta = c.is_forward ? undefined : inboundMetaMap.get(`${c.node_id}:${c.inbound_tag}`)
      const protocol = c.is_forward
        ? undefined
        : meta?.protocol ?? (c.id.startsWith('snell-') ? 'snell' : undefined)
      const inboundName = c.is_forward
        ? c.forward_deleted
          ? '已删除的转发'
          : c.forward_name || `转发 #${c.forward_id ?? ''}`
        : meta?.name ?? c.inbound_tag
      return {
        ...c,
        nodeName: nodeNameMap.get(c.node_id) ?? `服务器 #${c.node_id}`,
        inboundName,
        protocol,
        key: `${c.node_id}:${c.id}`,
      }
    })
  }, [connsQ.data?.conns, nodeNameMap, inboundMetaMap])

  const filtered = useMemo(() => {
    const base = hideFwd ? allConns.filter((c) => !c.is_forward) : allConns
    const q = search.trim().toLowerCase()
    if (!q) return base
    return base.filter((c) => {
      const protoLabel = c.protocol ? getProtocolMeta(c.protocol).label : c.is_forward ? '转发' : ''
      const userLabel = formatConnUserDisplay(c, userNameMap)
      return `${c.source} ${c.destination} ${c.inbound_tag} ${c.inboundName} ${c.forward_name ?? ''} ${c.nodeName} ${userLabel} ${c.protocol ?? ''} ${protoLabel}`
        .toLowerCase()
        .includes(q)
    })
  }, [allConns, hideFwd, search, userNameMap])

  const filteredKeySet = useMemo(() => new Set(filtered.map((c) => c.key)), [filtered])
  const validSelected = useMemo(() => {
    const next = new Set<string>()
    for (const k of selected) {
      if (filteredKeySet.has(k)) next.add(k)
    }
    return next
  }, [selected, filteredKeySet])

  useEffect(() => {
    setPage(1)
  }, [search, filterNode, filterUser, hideFwd])

  const totalPages = Math.max(1, Math.ceil(filtered.length / CONN_PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const paged = useMemo(
    () => filtered.slice((safePage - 1) * CONN_PAGE_SIZE, safePage * CONN_PAGE_SIZE),
    [filtered, safePage],
  )

  const allVisibleSelected =
    filtered.length > 0 && filtered.every((c) => validSelected.has(c.key))

  const toggleOne = (key: string, checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (checked) next.add(key)
      else next.delete(key)
      return next
    })
  }

  const toggleAllVisible = (checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev)
      for (const c of filtered) {
        if (checked) next.add(c.key)
        else next.delete(c.key)
      }
      return next
    })
  }

  const requestSingleKill = (conn: DisplayConn) => {
    const destPart = conn.destination ? `（${conn.destination}）` : ''
    setConfirmKill({
      title: '断开实时连接',
      desc: `确定强制断开服务器「${conn.nodeName}」上的连接 ${conn.id}${destPart}吗？`,
      targets: [conn],
    })
  }

  const requestBulkKill = () => {
    const targets = filtered.filter((c) => validSelected.has(c.key))
    if (!targets.length) return
    setConfirmKill({
      title: '批量断开连接',
      desc: `确定强制断开当前筛选下选中的 ${targets.length} 条在线连接吗？`,
      targets,
    })
  }

  const executeKill = async () => {
    if (!confirmKill) return
    setKilling(true)
    try {
      const byNode = new Map<number, string[]>()
      for (const t of confirmKill.targets) {
        const list = byNode.get(t.node_id) ?? []
        list.push(t.id)
        byNode.set(t.node_id, list)
      }
      const entries = Array.from(byNode.entries())
      const settled = await Promise.allSettled(
        entries.map(([nid, ids]) => killNodeConns(nid, { ids })),
      )
      const succeededNodeIds = new Set<number>()
      let succeededCount = 0
      let failedCount = 0
      let firstErrMsg = ''
      settled.forEach((result, idx) => {
        const [nid, ids] = entries[idx]
        if (result.status === 'fulfilled') {
          succeededNodeIds.add(nid)
          succeededCount += ids.length
        } else {
          failedCount += ids.length
          if (!firstErrMsg) {
            firstErrMsg =
              result.reason instanceof ApiError ? result.reason.message : '断开连接失败'
          }
        }
      })
      if (succeededNodeIds.size > 0) {
        setSelected((prev) => {
          const next = new Set(prev)
          for (const t of confirmKill.targets) {
            if (succeededNodeIds.has(t.node_id)) next.delete(t.key)
          }
          return next
        })
      }
      void qc.invalidateQueries({ queryKey: connKeys.all })
      void qc.invalidateQueries({ queryKey: ['audit-logs'] })
      if (failedCount === 0) {
        toast.success(`已断开 ${succeededCount} 条连接`)
        setConfirmKill(null)
      } else if (succeededCount > 0) {
        toast.warning(`已断开 ${succeededCount} 条连接，${failedCount} 条失败：${firstErrMsg}`)
        setConfirmKill(null)
      } else {
        toast.error(firstErrMsg || '断开连接失败')
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '断开连接失败')
    } finally {
      setKilling(false)
    }
  }

  const nowSec = Math.floor(Date.now() / 1000)

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">实时连接</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">
            并发汇总 {nodesQ.data !== undefined ? onlineNodes.length : '—'} 台在线服务器的活跃代理会话，支持单条与批量强制断开
          </p>
        </div>
        <Button
          variant="default"
          disabled={isFetching}
          onClick={() => {
            void qc.invalidateQueries({ queryKey: connKeys.all })
            toast.success('已刷新实时连接列表')
          }}
        >
          <RefreshCw className={isFetching ? 'animate-spin' : ''} />
          刷新
        </Button>
      </div>

      {isLoading ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <Skeleton className="h-8 w-64" />
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-11 w-full" />
            ))}
            <SlowLoadHint
              loading={isLoading}
              onRetry={() => {
                void nodesQ.refetch()
                void connsQ.refetch()
              }}
            />
          </CardContent>
        </Card>
      ) : nodesQ.isError || connsQ.isError ? (
        <ErrorState
          title="加载实时连接失败"
          message={
            (connsQ.error instanceof Error && connsQ.error.message) ||
            (nodesQ.error instanceof Error && nodesQ.error.message) ||
            '请稍后重试'
          }
          onRetry={() => {
            void nodesQ.refetch()
            void connsQ.refetch()
          }}
        />
      ) : (
        <>
          {partialNodeNames.length > 0 && (
            <div className="flex items-center gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-2.5 text-[13px] text-warning">
              <AlertTriangle className="size-4 shrink-0" />
              <span>
                {partialNodeNames.length} 台服务器响应较慢，暂未包含：{partialNodeNames.join('、')}（下一轮刷新将自动补上）
              </span>
            </div>
          )}

          <Card>
            <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-border px-4 py-3 md:px-5">
              <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
                <div className="relative w-full sm:w-auto">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
                  <Input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    {...searchIme}
                    placeholder="搜索来源、目标或入站…"
                    className="w-full pl-8 sm:w-[220px]"
                  />
                </div>
                <Select
                  value={filterNode}
                  onChange={setFilterNode}
                  options={[
                    { value: 'all', label: '全部服务器' },
                    ...nodes.map((n) => ({ value: String(n.id), label: n.online ? n.name : `${n.name}（离线）` })),
                  ]}
                  ariaLabel="按服务器筛选"
                />
              <Select
                value={filterUser}
                onChange={setFilterUser}
                options={[
                  { value: 'all', label: '全部用户' },
                  ...users.map((u) => ({ value: String(u.id), label: u.name })),
                ]}
                ariaLabel="按用户筛选"
              />
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-[12px] text-foreground-secondary hover:bg-accent/50">
                <Checkbox
                  ariaLabel="隐藏转发连接"
                  checked={hideFwd}
                  onChange={(checked) => setHideFwdParam(checked ? '1' : '0')}
                />
                <span>隐藏转发连接</span>
              </label>
            </div>
            <span className="tabular-mono text-[12px] text-muted-foreground">
              显示 {filtered.length} 条
            </span>
          </div>

          {validSelected.size > 0 && (
            <div className="flex items-center justify-between gap-3 border-b border-primary-border bg-primary-soft px-5 py-2.5 text-[13px] font-medium text-primary-ink">
              <span>已选中 {validSelected.size} 条连接</span>
              <div className="flex items-center gap-2">
                <Button variant="outline" size="xs" onClick={() => setSelected(new Set())}>
                  取消选择
                </Button>
                <Button variant="destructive" size="xs" onClick={requestBulkKill}>
                  批量断开
                </Button>
              </div>
            </div>
          )}

          {filtered.length === 0 ? (
            <CardContent className="p-0">
              <EmptyState
                icon={<GitFork />}
                title="当前无活跃代理连接"
                description={
                  onlineNodes.length === 0
                    ? '当前没有在线服务器，待服务器连入后即可查看实时连接。'
                    : '所有在线服务器运行正常，目前没有匹配筛选条件的代理会话。'
                }
              />
            </CardContent>
          ) : (
            <>
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-9" title="全选当前筛选的全部连接">
                        <Checkbox
                          ariaLabel="全选当前筛选的全部连接"
                          checked={allVisibleSelected}
                          onChange={toggleAllVisible}
                        />
                      </TableHead>
                      <TableHead className="w-[14%]">用户 / 服务器</TableHead>
                      <TableHead className="w-[19%]">入站 / 协议</TableHead>
                      <TableHead className="w-[18%]">来源地址</TableHead>
                      <TableHead className="w-[18%]">
                        <span className="inline-flex items-center gap-1">
                          <span>目标地址</span>
                          <Tooltip content={EMPTY_CONN_DEST_HINT} side="top">
                            <span
                              tabIndex={0}
                              aria-label={EMPTY_CONN_DEST_HINT}
                              className="inline-flex cursor-help items-center text-muted-subtle hover:text-foreground"
                            >
                              <Info className="size-3.5" />
                            </span>
                          </Tooltip>
                        </span>
                      </TableHead>
                      <TableHead className="w-[12%] whitespace-nowrap text-right">已传输流量</TableHead>
                      <TableHead className="w-[9%] whitespace-nowrap text-right">时长</TableHead>
                      <TableHead className="w-[8%] whitespace-nowrap text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {paged.map((c) => (
                      <TableRow key={c.key}>
                        <TableCell>
                          <Checkbox
                            ariaLabel={`选择连接 ${c.id}`}
                            checked={validSelected.has(c.key)}
                            onChange={(checked) => toggleOne(c.key, checked)}
                          />
                        </TableCell>
                        <TableCell>
                          <div className="truncate font-semibold text-foreground">
                            {formatConnUserDisplay(c, userNameMap)}
                          </div>
                          <div className="truncate text-[11px] text-muted-foreground">{c.nodeName}</div>
                        </TableCell>
                        <TableCell>
                          <div
                            className="truncate text-[12px] font-medium text-foreground"
                            title={c.inboundName}
                          >
                            {c.is_forward && c.forward_id && !c.forward_deleted ? (
                              <Link
                                to="/forwards/$forwardId"
                                params={{ forwardId: String(c.forward_id) }}
                                className="text-primary-ink hover:underline"
                              >
                                {c.inboundName}
                              </Link>
                            ) : (
                              c.inboundName
                            )}
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1">
                            {c.is_forward ? (
                              <Tooltip content={FORWARD_CONN_TOOLTIP} side="top">
                                <Badge variant="info" className="cursor-help text-[11px]">
                                  转发
                                </Badge>
                              </Tooltip>
                            ) : (
                              c.protocol && <ProtocolBadge protocol={c.protocol} />
                            )}
                            <Badge className="text-[11px]">{c.network.toUpperCase()}</Badge>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-col items-start gap-1">
                            <IpWithGeo ip={c.source} />
                            {extractIPHost(c.source) && (
                              <button
                                type="button"
                                onClick={() => setBlockSourceIP(extractIPHost(c.source))}
                                className="inline-flex cursor-pointer items-center gap-1 rounded px-1 py-0.5 text-[11px] font-medium text-destructive hover:bg-destructive-soft"
                              >
                                <ShieldBan className="size-3" />
                                屏蔽此 IP
                              </button>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          {c.destination ? (
                            <EllipsisCell text={c.destination} className="tabular-mono" />
                          ) : (
                            <Tooltip content={EMPTY_CONN_DEST_HINT} side="top">
                              <span
                                tabIndex={0}
                                title={EMPTY_CONN_DEST_HINT}
                                className="inline-flex cursor-help items-center gap-1 border-b border-dotted border-muted-foreground/60 text-muted-foreground"
                              >
                                —
                              </span>
                            </Tooltip>
                          )}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px] leading-snug">
                          <div className="text-[var(--chart-up)]">↑ {fmtBytes(c.up)}</div>
                          <div className="text-[var(--chart-down)]">↓ {fmtBytes(c.down)}</div>
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                          {fmtDuration(Math.max(0, nowSec - c.start))}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <Button
                            variant="destructive-outline"
                            size="xs"
                            onClick={() => requestSingleKill(c)}
                          >
                            断开
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
                {paged.map((c) => (
                  <div key={c.key} className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3">
                    <div className="flex items-center justify-between gap-2">
                      <strong className="min-w-0 truncate text-[13px]">
                        {formatConnUserDisplay(c, userNameMap)} · {c.nodeName}
                      </strong>
                      <div className="flex shrink-0 items-center gap-1">
                        {c.is_forward ? (
                          <Tooltip content={FORWARD_CONN_TOOLTIP} side="top">
                            <Badge variant="info" className="cursor-help text-[11px]">
                              转发
                            </Badge>
                          </Tooltip>
                        ) : (
                          c.protocol && <ProtocolBadge protocol={c.protocol} />
                        )}
                        {c.is_forward && c.forward_id && !c.forward_deleted ? (
                          <Link
                            to="/forwards/$forwardId"
                            params={{ forwardId: String(c.forward_id) }}
                            className="max-w-[140px] truncate text-[12px] font-medium text-primary-ink hover:underline"
                          >
                            {c.inboundName}
                          </Link>
                        ) : (
                          <Badge className="max-w-[140px] truncate">
                            {c.network.toUpperCase()} · {c.inboundName}
                          </Badge>
                        )}
                      </div>
                    </div>
                    {c.destination ? (
                      <div className="tabular-mono truncate text-[12px]" title={c.destination}>
                        {c.destination}
                      </div>
                    ) : (
                      <Tooltip content={EMPTY_CONN_DEST_HINT} side="top">
                        <span
                          tabIndex={0}
                          className="inline-flex cursor-help items-center gap-1 text-[12px] text-muted-foreground"
                        >
                          <span className="border-b border-dotted border-muted-foreground/60">—</span>
                          <span className="text-[11px] opacity-80">（Snell 可在访问记录查看）</span>
                        </span>
                      </Tooltip>
                    )}
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
                      <IpWithGeo ip={c.source} inline />
                      {extractIPHost(c.source) && (
                        <Button
                          variant="outline"
                          size="xs"
                          className="text-destructive hover:text-destructive"
                          onClick={() => setBlockSourceIP(extractIPHost(c.source))}
                        >
                          <ShieldBan className="size-3" />
                          屏蔽此 IP
                        </Button>
                      )}
                    </div>
                    <div className="tabular-mono flex items-center justify-between text-[12px] text-muted-foreground">
                      <span>
                        ↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)}
                      </span>
                      <Button variant="destructive-outline" size="xs" onClick={() => requestSingleKill(c)}>
                        断开
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
              {totalPages > 1 && (
                <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-[12px] text-muted-foreground">
                  <span>
                    共 {filtered.length} 条连接，第 {safePage} / {totalPages} 页
                    {validSelected.size > 0 ? ` · 已选 ${validSelected.size} 条` : ''}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={safePage <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      上一页
                    </Button>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={safePage >= totalPages}
                      onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    >
                      下一页
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </Card>
        </>
      )}

      <ConfirmDialog
        open={confirmKill !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmKill(null)
        }}
        title={confirmKill?.title ?? '断开连接'}
        description={confirmKill?.desc ?? ''}
        confirmLabel={confirmKill && confirmKill.targets.length > 1 ? `断开 ${confirmKill.targets.length} 条` : '断开连接'}
        loading={killing}
        onConfirm={() => void executeKill()}
      />

      <IPBlockAddDialog
        open={blockSourceIP !== null}
        onOpenChange={(open) => {
          if (!open) setBlockSourceIP(null)
        }}
        initialPrefix={blockSourceIP ?? ''}
        defaultDurationMin={1440}
      />
    </div>
  )
}
