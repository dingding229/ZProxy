import { useMemo, useState } from 'react'
import { AlertCircle, Search } from 'lucide-react'
import type { ExtNodePreviewItem } from '@/api/extSources'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

const TARGET_LABEL_MAP: Record<string, string> = {
  clash: 'Clash',
  mihomo: 'Mihomo',
  stash: 'Stash',
  singbox: 'sing-box',
  surge: 'Surge',
  qx: 'QX',
  loon: 'Loon',
  egern: 'Egern',
  shadowrocket: 'Shadowrocket',
  v2ray: 'V2Ray',
  uri: 'URI',
}

export function ExtSourceNodesTable({
  nodes,
  edit,
  maxHeightClass = 'max-h-[320px]',
}: {
  nodes: ExtNodePreviewItem[]
  edit?: {
    restore: boolean
    busy: boolean
    selected: Set<string>
    toggle: (keys: string[], checked: boolean) => void
    act: (keys: string[]) => void
  }
  maxHeightClass?: string
}) {
  const [kw, setKw] = useState('')
  const [showSkippedOnly, setShowSkippedOnly] = useState(false)

  const summary = useMemo(() => {
    let valid = 0
    let skipped = 0
    for (const n of nodes) {
      if (n.skipped_reason) skipped += 1
      else valid += 1
    }
    return { valid, skipped }
  }, [nodes])

  const filtered = useMemo(() => {
    const q = kw.trim().toLowerCase()
    return nodes.filter((n) => {
      if (showSkippedOnly && !n.skipped_reason) return false
      if (!q) return true
      const hay = `${n.name} ${n.type} ${n.server}:${n.port} ${n.skipped_reason}`.toLowerCase()
      return hay.includes(q)
    })
  }, [nodes, kw, showSkippedOnly])

  const keys = filtered.filter((n) => n.key && !n.skipped_reason).map((n) => n.key)
  if (nodes.length === 0) {
    return (
      <div className="rounded-[8px] border border-dashed border-border bg-muted/20 px-4 py-6 text-center text-[12.5px] text-muted-foreground">
        暂无解析出的节点
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[12px]">
          {edit ? (
            <>
              <Checkbox ariaLabel="全选当前筛选的节点" checked={keys.length > 0 && keys.every((k) => edit.selected.has(k))}
                disabled={edit.busy || !keys.length} onChange={(checked) => edit.toggle(keys, checked)} />
              <span>全选当前列表（{keys.length}）</span>
              <Button variant={edit.restore ? 'outline' : 'destructive-outline'} size="xs"
                disabled={!edit.selected.size || edit.busy} onClick={() => edit.act([...edit.selected])}>
                {edit.restore ? '恢复' : '批量删除'} ({edit.selected.size})
              </Button>
            </>
          ) : (
          <span className="font-medium text-foreground">
            识别 {summary.valid} 个，跳过 {summary.skipped} 行
          </span>
          )}
          {!edit && <Badge variant="success">有效 {summary.valid}</Badge>}
          {summary.skipped > 0 && (
            <button
              type="button"
              onClick={() => setShowSkippedOnly((v) => !v)}
              className="cursor-pointer"
            >
              <Badge variant={showSkippedOnly ? 'destructive' : 'warning'}>
                跳过 {summary.skipped}
                {showSkippedOnly ? '（仅看跳过）' : ''}
              </Badge>
            </button>
          )}
        </div>
        {nodes.length > 5 && (
          <div className="relative w-full sm:w-[220px]">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
            <Input
              value={kw}
              onChange={(e) => setKw(e.target.value)}
              placeholder="搜索节点名、协议或地址…"
              className="h-8 pl-8 text-[12px]"
            />
          </div>
        )}
      </div>

      <div className={`overflow-y-auto rounded-[8px] border border-border ${maxHeightClass}`}>
        {edit ? (
          <div className="divide-y divide-border">
            {filtered.length === 0 && <p className="p-4 text-center text-xs text-muted-foreground">无匹配的节点</p>}
            {filtered.map((n, idx) => (
              <div key={n.key || `skipped-${idx}`} className="flex items-center gap-2.5 px-3 py-2 text-[13px]">
                {n.key && <Checkbox ariaLabel={`选择 ${n.name}`} checked={edit.selected.has(n.key)}
                  disabled={edit.busy} onChange={(checked) => edit.toggle([n.key], checked)} />}
                <div className="min-w-0 flex-1">
                  <div className="truncate font-medium" title={n.name}>{n.name || `第 ${n.line} 行`}</div>
                  <div className="truncate text-xs text-muted-foreground" title={`${n.server}:${n.port}`}>
                    {n.type} {n.server && `${n.server}:${n.port}`}
                  </div>
                  {n.skipped_reason ? <span className="text-xs text-warning">跳过：{n.skipped_reason}</span> :
                    <div className="text-[11px] text-muted-foreground">{n.supported_targets.map((t) => TARGET_LABEL_MAP[t] ?? t).join(' · ')}</div>}
                </div>
                {n.key && <Button size="xs" variant={edit.restore ? 'outline' : 'destructive-outline'}
                  disabled={edit.busy} onClick={() => edit.act([n.key])}>{edit.restore ? '恢复' : '删除'}</Button>}
              </div>
            ))}
          </div>
        ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>节点名</TableHead>
              <TableHead className="w-[1%]">协议</TableHead>
              <TableHead className="w-[1%]">服务器:端口</TableHead>
              <TableHead>支持客户端 / 跳过原因</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.length === 0 ? (
              <TableRow>
                <TableCell colSpan={4} className="py-6 text-center text-[12.5px] text-muted-foreground">
                  无匹配的节点
                </TableCell>
              </TableRow>
            ) : (
              filtered.map((n, idx) => (
                <TableRow key={`${n.name}-${n.server}-${n.port}-${idx}`}>
                  <TableCell className="max-w-[220px] truncate font-medium text-foreground" title={n.name}>
                    {n.name || (n.line > 0 ? `第 ${n.line} 行` : '未命名节点')}
                  </TableCell>
                  <TableCell className="w-[1%] whitespace-nowrap">
                    <Badge variant="info" className="uppercase">
                      {n.type || 'unknown'}
                    </Badge>
                  </TableCell>
                  <TableCell className="tabular-mono w-[1%] whitespace-nowrap text-[12px] text-muted-foreground">
                    {n.server ? `${n.server}${n.port > 0 ? `:${n.port}` : ''}` : '—'}
                  </TableCell>
                  <TableCell className="min-w-[180px]">
                    {n.skipped_reason ? (
                      <span className="inline-flex items-center gap-1 text-[12px] text-warning">
                        <AlertCircle className="size-3.5 shrink-0" />
                        <span>不支持：{n.skipped_reason}</span>
                      </span>
                    ) : n.supported_targets.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {n.supported_targets.map((t) => (
                          <span
                            key={t}
                            className="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground"
                          >
                            {TARGET_LABEL_MAP[t] ?? t}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <span className="text-[12px] text-muted-subtle">—</span>
                    )}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        )}
      </div>
    </div>
  )
}
