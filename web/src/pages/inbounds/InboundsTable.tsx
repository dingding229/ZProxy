import { Link, useNavigate } from '@tanstack/react-router'
import { ArrowDown, ArrowUp, ArrowUpDown, Globe, Pencil, Trash2 } from 'lucide-react'
import type { Inbound } from '@/api/types'
import type { InboundSortDir, InboundTableSortKey } from '@/lib/inboundOrder'
import {
  formatInboundListen,
  getInboundDisplayName,
  getInboundLayerTags,
  isCertExpiringSoon,
  summarizeInboundSettings,
} from '@/lib/protocols'
import { formatPortRange } from '@/lib/relays'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TruncateCell } from '@/components/ui/table'

export interface AggregatedInbound extends Inbound {
  nodeName: string
}

function SortableHead({
  label,
  sortKey,
  activeKey,
  activeDir,
  onToggle,
  className,
}: {
  label: string
  sortKey: InboundTableSortKey
  activeKey: InboundTableSortKey | ''
  activeDir: InboundSortDir | ''
  onToggle: (key: InboundTableSortKey) => void
  className?: string
}) {
  const isActive = activeKey === sortKey && Boolean(activeDir)
  const ariaSort = isActive ? (activeDir === 'asc' ? 'ascending' : 'descending') : 'none'
  return (
    <TableHead className={className} aria-sort={ariaSort}>
      <button
        type="button"
        onClick={() => onToggle(sortKey)}
        className="inline-flex cursor-pointer items-center gap-1 font-medium text-inherit hover:text-foreground focus-visible:outline-none focus-visible:underline"
      >
        <span>{label}</span>
        {isActive ? (
          activeDir === 'asc' ? (
            <ArrowUp className="size-3 text-primary-ink" />
          ) : (
            <ArrowDown className="size-3 text-primary-ink" />
          )
        ) : (
          <ArrowUpDown className="size-3 opacity-45" />
        )}
      </button>
    </TableHead>
  )
}

export function InboundsTable({
  items,
  hideNodeCol = false,
  userNameMap,
  sortBy = '',
  sortDir = '',
  onToggleSort,
  onSelectSort,
  onEdit,
  onDelete,
  onAddExtEntry,
}: {
  items: AggregatedInbound[]
  hideNodeCol?: boolean
  userNameMap: Map<number, string>
  sortBy?: InboundTableSortKey | ''
  sortDir?: InboundSortDir | ''
  onToggleSort?: (key: InboundTableSortKey) => void
  onSelectSort?: (key: InboundTableSortKey | '', dir: InboundSortDir | '') => void
  onEdit: (id: number) => void
  onDelete: (ib: AggregatedInbound) => void
  onAddExtEntry?: (ib: AggregatedInbound) => void
}) {
  const navigate = useNavigate()
  const mobileSortValue = sortBy && sortDir ? `${sortBy}:${sortDir}` : ''
  const mobileSortOptions = [
    { value: '', label: '默认顺序' },
    { value: 'name:asc', label: '名称（升序）' },
    { value: 'name:desc', label: '名称（降序）' },
    ...(!hideNodeCol
      ? [
          { value: 'node:asc', label: '服务器（升序）' },
          { value: 'node:desc', label: '服务器（降序）' },
        ]
      : []),
    { value: 'protocol:asc', label: '协议（升序）' },
    { value: 'protocol:desc', label: '协议（降序）' },
    { value: 'port:asc', label: '端口（升序）' },
    { value: 'port:desc', label: '端口（降序）' },
    { value: 'access_log:desc', label: '日志（开启优先）' },
    { value: 'enabled:desc', label: '状态（启用优先）' },
  ]
  const handleMobileSort = (val: string) => {
    if (!onSelectSort) return
    if (!val) {
      onSelectSort('', '')
      return
    }
    const [k, d] = val.split(':')
    onSelectSort(k as InboundTableSortKey, (d === 'desc' ? 'desc' : 'asc') as InboundSortDir)
  }

  return (
    <>
      <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              {onToggleSort ? (
                <SortableHead
                  label="入站名称"
                  sortKey="name"
                  activeKey={sortBy}
                  activeDir={sortDir}
                  onToggle={onToggleSort}
                  className="w-[16%]"
                />
              ) : (
                <TableHead className="w-[16%]">入站名称</TableHead>
              )}
              {!hideNodeCol &&
                (onToggleSort ? (
                  <SortableHead
                    label="所属服务器"
                    sortKey="node"
                    activeKey={sortBy}
                    activeDir={sortDir}
                    onToggle={onToggleSort}
                    className="w-[10%]"
                  />
                ) : (
                  <TableHead className="w-[10%]">所属服务器</TableHead>
                ))}
              {onToggleSort ? (
                <SortableHead
                  label="协议"
                  sortKey="protocol"
                  activeKey={sortBy}
                  activeDir={sortDir}
                  onToggle={onToggleSort}
                  className="w-[14%]"
                />
              ) : (
                <TableHead className="w-[14%]">协议</TableHead>
              )}
              {onToggleSort ? (
                <SortableHead
                  label="端口 / 监听"
                  sortKey="port"
                  activeKey={sortBy}
                  activeDir={sortDir}
                  onToggle={onToggleSort}
                  className="w-[10%]"
                />
              ) : (
                <TableHead className="w-[10%]">端口 / 监听</TableHead>
              )}
              <TableHead className="w-[9%] whitespace-nowrap">入口</TableHead>
              <TableHead className="w-[15%]">关键参数</TableHead>
              {onToggleSort ? (
                <SortableHead
                  label="日志"
                  sortKey="access_log"
                  activeKey={sortBy}
                  activeDir={sortDir}
                  onToggle={onToggleSort}
                  className="w-[5%] whitespace-nowrap"
                />
              ) : (
                <TableHead className="w-[5%] whitespace-nowrap">日志</TableHead>
              )}
              <TableHead className="w-[14%] whitespace-nowrap text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={hideNodeCol ? 7 : 8}
                  className="py-10 text-center text-muted-foreground"
                >
                  没有匹配的入站配置
                </TableCell>
              </TableRow>
            ) : (
              items.map((ib) => {
                const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings, ib.public_port)
                const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
                const userPorts = (ib.user_ports ?? []).map((it) => ({
                  label: it.user_name || userNameMap.get(it.user_id) || `#${it.user_id}`,
                  port: it.port,
                }))
                const certNotAfter = ib.cert_ref?.not_after ?? ib.cert_info?.not_after
                const certWarn = Boolean(certNotAfter && isCertExpiringSoon(certNotAfter))
                const relayCount = ib.relay_count ?? ib.relays?.length ?? 0
                const displayName = getInboundDisplayName(ib)
                return (
                  <TableRow key={ib.id}>
                    <TableCell>
                      <div className="flex min-w-0 items-center gap-1.5">
                        <Link
                          to="/inbounds/$inboundId"
                          params={{ inboundId: String(ib.id) }}
                          className="min-w-0 truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                          title={displayName}
                        >
                          {displayName}
                        </Link>
                        {!ib.enabled && (
                          <Badge className="shrink-0 font-sans text-[11px]">已停用</Badge>
                        )}
                      </div>
                    </TableCell>
                    {!hideNodeCol && (
                      <TableCell>
                        <Link
                          to="/nodes/$nodeId"
                          params={{ nodeId: String(ib.node_id) }}
                          className="block truncate text-primary-ink hover:underline"
                          title={ib.nodeName}
                        >
                          {ib.nodeName}
                        </Link>
                      </TableCell>
                    )}
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1">
                        <ProtocolBadge protocol={ib.protocol} />
                        {layerTags.map((t) => (
                          <Badge key={t} className="text-[11px]">
                            {t}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="tabular-mono truncate font-semibold">{listen.primary}</div>
                      <div className="truncate text-[11px] text-muted-foreground">{listen.sub}</div>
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
                            <span className="text-[10px] text-muted-foreground">
                              +{userPorts.length - 3}
                            </span>
                          )}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      {relayCount === 0 ? (
                          <span>直连</span>
                        ) : (
                          <div className="flex flex-wrap items-center gap-1">
                            <span>直连</span>
                            <span
                              tabIndex={0}
                              className="group relative inline-flex cursor-default items-center rounded-full border border-border bg-muted px-1.5 py-0 text-[11px] font-medium text-primary-ink"
                            >
                              +{relayCount} 转发
                              {ib.relays && ib.relays.length > 0 && (
                                <div className="pointer-events-none absolute left-0 top-[calc(100%+6px)] z-40 hidden min-w-[180px] rounded-[8px] bg-foreground p-2 text-[11px] text-background shadow-lg group-hover:block group-focus:block">
                                  <div className="flex flex-col gap-1">
                                    {ib.relays.map((rf) => (
                                      <div
                                        key={rf.forward_id}
                                        className="flex items-center justify-between gap-3"
                                      >
                                        <span>{rf.node_name}</span>
                                        <span className="tabular-mono opacity-85">
                                          :{formatPortRange(rf.port, rf.port_end)}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </span>
                          </div>
                        )}
                      </TableCell>
                    <TableCell>
                      <TruncateCell
                        text={summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info, ib.cert_ref)}
                        className={certWarn ? 'font-medium text-warning' : 'text-muted-foreground'}
                      />
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      {ib.access_log ? (
                        <Badge variant="info">开启</Badge>
                      ) : (
                        <span className="text-muted-foreground">关闭</span>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right">
                      <div className="inline-flex items-center gap-1">
                        <Link to="/inbounds/$inboundId" params={{ inboundId: String(ib.id) }}>
                          <Button variant="outline" size="xs">
                            详情
                          </Button>
                        </Link>
                        {onAddExtEntry && (
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            title="添加外部入口"
                            aria-label="添加外部入口"
                            onClick={() => onAddExtEntry(ib)}
                          >
                            <Globe className="size-3.5" />
                          </Button>
                        )}
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          title="编辑入站"
                          aria-label="编辑入站"
                          onClick={() => onEdit(ib.id)}
                        >
                          <Pencil className="size-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          title="删除入站"
                          aria-label="删除入站"
                          className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                          onClick={() => onDelete(ib)}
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
        {onSelectSort && items.length > 0 && (
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12px] text-muted-foreground">排序方式</span>
            <Select
              value={mobileSortValue}
              onChange={handleMobileSort}
              options={mobileSortOptions}
              ariaLabel="排序方式"
              className="w-[170px]"
            />
          </div>
        )}
        {items.length === 0 ? (
          <div className="py-8 text-center text-[13px] text-muted-foreground">没有匹配的入站配置</div>
        ) : null}
        {items.map((ib) => {
          const listen = formatInboundListen(ib.listen, ib.port, ib.protocol, ib.settings, ib.public_port)
          const layerTags = getInboundLayerTags(ib.protocol, ib.settings)
          const displayName = getInboundDisplayName(ib)
          return (
            <div
              key={ib.id}
              onClick={() =>
                void navigate({ to: '/inbounds/$inboundId', params: { inboundId: String(ib.id) } })
              }
              className="flex cursor-pointer flex-col gap-2 rounded-[10px] border border-border bg-card p-3 active:bg-accent/60"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <strong className="block truncate text-[13px]">{displayName}</strong>
                </div>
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
                <span className="truncate">
                  {ib.nodeName} · {summarizeInboundSettings(ib.protocol, ib.settings, ib.cert_info, ib.cert_ref)}
                </span>
                <span className="tabular-mono shrink-0">{listen.primary}</span>
              </div>
              <div
                className="flex items-center justify-end gap-1.5 border-t border-border pt-2"
                onClick={(e) => e.stopPropagation()}
              >
                <Link to="/inbounds/$inboundId" params={{ inboundId: String(ib.id) }}>
                  <Button variant="outline" size="xs">
                    详情
                  </Button>
                </Link>
                {onAddExtEntry && (
                  <Button variant="outline" size="xs" onClick={() => onAddExtEntry(ib)}>
                    添加外部入口
                  </Button>
                )}
                <Button variant="outline" size="xs" onClick={() => onEdit(ib.id)}>
                  <Pencil className="size-3" />
                  编辑
                </Button>
                <Button variant="destructive-outline" size="xs" onClick={() => onDelete(ib)}>
                  <Trash2 className="size-3" />
                  删除
                </Button>
              </div>
            </div>
          )
        })}
      </div>
    </>
  )
}
