import { Link } from '@tanstack/react-router'
import { Globe, Pencil, Trash2 } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { Forward } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import {
  formatForwardListen,
  formatForwardNetwork,
} from '@/lib/relays'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  ForwardLatencyCell,
  ForwardListenCell,
  ForwardStatusBadge,
  RelayTargetLink,
} from '@/components/forwards/ForwardShared'

export function ForwardsRelayList({
  filtered,
  nodeMap,
  forwardMap,
  isTogglePending,
  onToggleEnabled,
  onEnableHealthCheck,
  onEdit,
  onDelete,
  onAddExtEntry,
}: {
  filtered: Forward[]
  nodeMap: Map<number, NodeItem>
  forwardMap: Map<number, Forward>
  isTogglePending: boolean
  onToggleEnabled: (f: Forward) => void
  onEnableHealthCheck: (f: Forward) => void
  onEdit: (f: Forward) => void
  onDelete: (f: Forward) => void
  onAddExtEntry?: (f: Forward) => void
}) {
  return (
    <>
      <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-[112px] xl:w-[144px]">名称</TableHead>
              <TableHead className="w-[74px] xl:w-[90px] px-2">转发服务器</TableHead>
              <TableHead className="w-[100px] xl:w-[132px] px-2 whitespace-nowrap">监听</TableHead>
              <TableHead className="w-[62px] px-2 whitespace-nowrap">协议</TableHead>
              <TableHead className="px-2">目标</TableHead>
              <TableHead className="w-[86px] px-2 whitespace-nowrap">延迟</TableHead>
              <TableHead className="w-[80px] px-2 whitespace-nowrap text-right">今日流量</TableHead>
              <TableHead className="w-[86px] px-2 whitespace-nowrap">状态</TableHead>
              <TableHead className="w-[154px] px-2 whitespace-nowrap text-right last:pr-3">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.map((f) => {
              const netLabel = formatForwardNetwork(f.network)
              return (
                <TableRow key={f.id}>
                  <TableCell>
                    <Link
                      to="/forwards/$forwardId"
                      params={{ forwardId: String(f.id) }}
                      className="line-clamp-2 break-words font-semibold leading-snug text-foreground hover:text-primary-ink hover:underline"
                      title={f.name}
                    >
                      {f.name}
                    </Link>
                    {f.remark && (
                      <div className="mt-0.5 line-clamp-1 break-words text-[11px] text-muted-foreground" title={f.remark}>
                        {f.remark}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="px-2">
                    <Link
                      to="/nodes/$nodeId"
                      params={{ nodeId: String(f.node_id) }}
                      className="block truncate text-primary-ink hover:underline"
                      title={f.node_name || nodeMap.get(f.node_id)?.name || `#${f.node_id}`}
                    >
                      {f.node_name || nodeMap.get(f.node_id)?.name || `#${f.node_id}`}
                    </Link>
                  </TableCell>
                  <TableCell className="px-2">
                    <ForwardListenCell
                      listen={f.listen}
                      port={f.port}
                      portEnd={f.port_end}
                      publicPort={f.public_port}
                      network={f.network}
                      sendThrough={f.send_through}
                      sendThroughStatus={f.send_through_status}
                      hideNetwork
                    />
                  </TableCell>
                  <TableCell className="px-2 whitespace-nowrap">
                    <Badge
                      variant={netLabel === 'TCP+UDP' ? 'info' : 'default'}
                      className="tabular-mono px-1.5 py-0 text-[11px]"
                    >
                      {netLabel}
                    </Badge>
                  </TableCell>
                  <TableCell className="px-2">
                    <RelayTargetLink forward={f} forwardMap={forwardMap} />
                  </TableCell>
                  <TableCell className="tabular-mono px-2 whitespace-nowrap" data-forward-latency-cell="">
                    <ForwardLatencyCell
                      forward={f}
                      forwardMap={forwardMap}
                      onEnableHealthCheck={onEnableHealthCheck}
                    />
                  </TableCell>
                  <TableCell className="tabular-mono px-2 whitespace-nowrap text-right text-[12px] leading-snug">
                    <div className="text-[var(--chart-up)]">↑ {fmtBytes(f.today_up)}</div>
                    <div className="text-[var(--chart-down)]">↓ {fmtBytes(f.today_down)}</div>
                  </TableCell>
                  <TableCell className="px-2 whitespace-nowrap">
                    <ForwardStatusBadge forward={f} />
                  </TableCell>
                  <TableCell className="px-2 whitespace-nowrap text-right last:pr-3">
                    <div className="inline-flex items-center gap-0.5">
                      <Link to="/forwards/$forwardId" params={{ forwardId: String(f.id) }}>
                        <Button variant="outline" size="xs">
                          详情
                        </Button>
                      </Link>
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={isTogglePending}
                        onClick={() => onToggleEnabled(f)}
                      >
                        {f.enabled ? '停用' : '启用'}
                      </Button>
                      {onAddExtEntry && Boolean(f.relay_inbound_id || f.relay_forward_id || f.relay_inbound) && (
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          title="添加外部入口"
                          aria-label="添加外部入口"
                          onClick={() => onAddExtEntry(f)}
                        >
                          <Globe className="size-3.5" />
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        title="编辑转发"
                        aria-label="编辑转发"
                        onClick={() => onEdit(f)}
                      >
                        <Pencil className="size-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        title="删除转发"
                        aria-label="删除转发"
                        className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                        onClick={() => onDelete(f)}
                      >
                        <Trash2 className="size-3.5" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </div>

      <div className="flex flex-col gap-2.5 p-3 md:hidden">
        {filtered.map((f) => (
          <div
            key={f.id}
            className="flex flex-col gap-2 rounded-[10px] border border-border bg-card p-3"
          >
            <div className="flex items-start justify-between gap-2">
              <Link
                to="/forwards/$forwardId"
                params={{ forwardId: String(f.id) }}
                className="min-w-0 break-words text-[14px] font-semibold leading-snug text-foreground hover:text-primary-ink"
                title={f.name}
              >
                {f.name}
              </Link>
              <span className="shrink-0">
                <ForwardStatusBadge forward={f} />
              </span>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
              <span>{f.node_name}</span>
              <span className="tabular-mono">
                {formatForwardListen(f.listen, f.port, f.port_end, f.public_port)} ({formatForwardNetwork(f.network)})
              </span>
            </div>
            {f.send_through && (
              <div className="tabular-mono flex flex-wrap items-center gap-1.5 text-[11.5px] text-muted-foreground">
                <span>出口 IP：{f.send_through}</span>
                {f.send_through_status === 'stripped' && (
                  <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                    旧 Agent 未生效
                  </Badge>
                )}
              </div>
            )}
            <div className="rounded-[6px] bg-muted/40 px-2.5 py-1.5 text-[12px]">
              <RelayTargetLink forward={f} forwardMap={forwardMap} />
            </div>
            <div className="flex items-center justify-between gap-2 text-[12px]">
              <div className="inline-flex items-center gap-1.5" data-forward-latency-cell="">
                <span className="text-muted-foreground">延迟</span>
                <ForwardLatencyCell
                  forward={f}
                  forwardMap={forwardMap}
                  onEnableHealthCheck={onEnableHealthCheck}
                />
              </div>
              <span className="tabular-mono text-[11.5px] text-muted-foreground">
                ↑ {fmtBytes(f.today_up)} · ↓ {fmtBytes(f.today_down)}
              </span>
            </div>
            <div className="flex flex-wrap items-center justify-end gap-1.5 border-t border-border pt-2">
              <Link to="/forwards/$forwardId" params={{ forwardId: String(f.id) }}>
                <Button variant="outline" size="xs">
                  详情
                </Button>
              </Link>
              <Button
                variant="outline"
                size="xs"
                disabled={isTogglePending}
                onClick={() => onToggleEnabled(f)}
              >
                {f.enabled ? '停用' : '启用'}
              </Button>
              {onAddExtEntry && Boolean(f.relay_inbound_id || f.relay_forward_id || f.relay_inbound) && (
                <Button variant="outline" size="xs" onClick={() => onAddExtEntry(f)}>
                  添加外部入口
                </Button>
              )}
              <Button variant="outline" size="xs" onClick={() => onEdit(f)}>
                <Pencil className="size-3" />
                编辑
              </Button>
              <Button variant="destructive-outline" size="xs" onClick={() => onDelete(f)}>
                <Trash2 className="size-3" />
                删除
              </Button>
            </div>
          </div>
        ))}
      </div>
    </>
  )
}
