import { Link } from '@tanstack/react-router'
import { ChevronDown, Pencil, Trash2 } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import type { Forward } from '@/api/types'
import { fmtBytes } from '@/lib/format'
import {
  formatForwardBalance,
  formatForwardListen,
  formatForwardNetwork,
  formatForwardTargetChain,
} from '@/lib/relays'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  ForwardListenCell,
  ForwardStatusBadge,
  ForwardTargetsCell,
  RelayTargetLink,
} from '@/components/forwards/ForwardShared'

export function ForwardsRelayList({
  filtered,
  nodeMap,
  isTogglePending,
  onToggleEnabled,
  onEdit,
  onDelete,
}: {
  filtered: Forward[]
  nodeMap: Map<number, NodeItem>
  isTogglePending: boolean
  onToggleEnabled: (f: Forward) => void
  onEdit: (f: Forward) => void
  onDelete: (f: Forward) => void
}) {
  return (
    <>
      <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-[13%]">名称</TableHead>
              <TableHead className="w-[10%]">转发节点</TableHead>
              <TableHead className="w-[11%]">监听</TableHead>
              <TableHead className="w-[8%] whitespace-nowrap">协议</TableHead>
              <TableHead className="w-[21%]">目标</TableHead>
              <TableHead className="w-[10%] whitespace-nowrap text-right">今日流量</TableHead>
              <TableHead className="w-[10%] whitespace-nowrap">状态</TableHead>
              <TableHead className="w-[17%] whitespace-nowrap text-right">操作</TableHead>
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
                      className="block truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                      title={f.name}
                    >
                      {f.name}
                    </Link>
                    {f.remark && (
                      <div className="truncate text-[11px] text-muted-foreground" title={f.remark}>
                        {f.remark}
                      </div>
                    )}
                  </TableCell>
                  <TableCell>
                    <Link
                      to="/nodes/$nodeId"
                      params={{ nodeId: String(f.node_id) }}
                      className="block truncate text-primary-ink hover:underline"
                      title={f.node_name || nodeMap.get(f.node_id)?.name || `#${f.node_id}`}
                    >
                      {f.node_name || nodeMap.get(f.node_id)?.name || `#${f.node_id}`}
                    </Link>
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <ForwardListenCell
                      listen={f.listen}
                      port={f.port}
                      portEnd={f.port_end}
                      network={f.network}
                      hideNetwork
                    />
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <Badge
                      variant={netLabel === 'TCP+UDP' ? 'info' : 'default'}
                      className="tabular-mono px-1.5 py-0 text-[11px]"
                    >
                      {netLabel}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <RelayTargetLink forward={f} />
                  </TableCell>
                  <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px] leading-snug">
                    <div className="text-[var(--chart-up)]">↑ {fmtBytes(f.today_up)}</div>
                    <div className="text-[var(--chart-down)]">↓ {fmtBytes(f.today_down)}</div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <ForwardStatusBadge forward={f} />
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-right">
                    <div className="inline-flex items-center gap-1">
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
        {filtered.map((f) => {
          const targetText = `→ ${formatForwardTargetChain(f)}`
          return (
            <div
              key={f.id}
              className="flex flex-col gap-2 rounded-[10px] border border-border bg-card p-3"
            >
              <div className="flex items-center justify-between gap-2">
                <Link
                  to="/forwards/$forwardId"
                  params={{ forwardId: String(f.id) }}
                  className="min-w-0 truncate text-[14px] font-semibold text-foreground hover:text-primary-ink"
                >
                  {f.name}
                </Link>
                <ForwardStatusBadge forward={f} />
              </div>
              <div className="flex items-center justify-between gap-2 text-[12px] text-muted-foreground">
                <span>{f.node_name}</span>
                <span className="tabular-mono">
                  {formatForwardListen(f.listen, f.port, f.port_end)} ({formatForwardNetwork(f.network)})
                </span>
              </div>
              <div className="tabular-mono flex items-center justify-between gap-2 text-[12px]">
                <span className="truncate">{targetText}</span>
                <span className="shrink-0 text-muted-foreground">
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
          )
        })}
      </div>
    </>
  )
}

export function ForwardsLegacyGenericCard({
  genericList,
  nodeMap,
  isTogglePending,
  onToggleEnabled,
  onDelete,
}: {
  genericList: Forward[]
  nodeMap: Map<number, NodeItem>
  isTogglePending: boolean
  onToggleEnabled: (f: Forward) => void
  onDelete: (f: Forward) => void
}) {
  if (genericList.length === 0) return null
  return (
    <Card>
      <details className="group">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 text-[13px] font-semibold text-foreground-secondary hover:text-foreground">
          <span className="inline-flex items-center gap-2">
            <ChevronDown className="size-4 transition-transform group-open:rotate-180" />
            <span>旧版通用转发（{genericList.length}）</span>
          </span>
          <span className="text-[12px] font-normal text-muted-foreground">
            仅保留存量停用与删除，不再支持新建或编辑
          </span>
        </summary>
        <div className="border-t border-border">
          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[18%]">名称</TableHead>
                  <TableHead className="w-[13%]">节点</TableHead>
                  <TableHead className="w-[15%]">监听</TableHead>
                  <TableHead className="w-[24%]">目标 / 均衡</TableHead>
                  <TableHead className="w-[10%] whitespace-nowrap">状态</TableHead>
                  <TableHead className="w-[20%] whitespace-nowrap text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {genericList.map((f) => (
                  <TableRow key={f.id}>
                    <TableCell>
                      <Link
                        to="/forwards/$forwardId"
                        params={{ forwardId: String(f.id) }}
                        className="block truncate font-semibold text-foreground hover:text-primary-ink hover:underline"
                        title={f.name}
                      >
                        {f.name}
                      </Link>
                    </TableCell>
                    <TableCell>
                      <Link
                        to="/nodes/$nodeId"
                        params={{ nodeId: String(f.node_id) }}
                        className="block truncate text-primary-ink hover:underline"
                      >
                        {f.node_name || nodeMap.get(f.node_id)?.name || `#${f.node_id}`}
                      </Link>
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <ForwardListenCell
                        listen={f.listen}
                        port={f.port}
                        portEnd={f.port_end}
                        network={f.network}
                      />
                    </TableCell>
                    <TableCell>
                      <ForwardTargetsCell forward={f} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <ForwardStatusBadge forward={f} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right">
                      <div className="inline-flex items-center gap-1">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={isTogglePending}
                          onClick={() => onToggleEnabled(f)}
                        >
                          {f.enabled ? '停用' : '启用'}
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                          onClick={() => onDelete(f)}
                        >
                          删除
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          <div className="flex flex-col gap-2 p-3 md:hidden">
            {genericList.map((f) => (
              <div
                key={f.id}
                className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/40 p-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-[13px] font-semibold">{f.name}</span>
                  <ForwardStatusBadge forward={f} />
                </div>
                <div className="flex items-center justify-between text-[12px] text-muted-foreground">
                  <span>
                    {f.node_name} · {formatForwardBalance(f.balance, f.targets.length)}
                  </span>
                  <span className="tabular-mono">
                    {formatForwardListen(f.listen, f.port, f.port_end)} ({formatForwardNetwork(f.network)})
                  </span>
                </div>
                <div className="flex items-center justify-end gap-1.5 pt-1">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={isTogglePending}
                    onClick={() => onToggleEnabled(f)}
                  >
                    {f.enabled ? '停用' : '启用'}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                    onClick={() => onDelete(f)}
                  >
                    删除
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </details>
    </Card>
  )
}
