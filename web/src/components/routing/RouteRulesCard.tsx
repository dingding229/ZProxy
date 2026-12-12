import { useState } from 'react'
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  GripVertical,
  Pencil,
  Plus,
  Trash2,
} from 'lucide-react'
import type { RouteRuleDraft, RuleConditions } from '@/api/routing'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Switch } from '@/components/ui/switch'

function summarizeConditions(c: RuleConditions): string[] {
  const parts: string[] = []
  if (c.geosite?.length) parts.push(`geosite:${c.geosite.join(',')}`)
  if (c.geoip?.length) parts.push(`geoip:${c.geoip.join(',')}`)
  if (c.domain_suffix?.length) {
    parts.push(
      `suffix:${c.domain_suffix.slice(0, 3).join(',')}${c.domain_suffix.length > 3 ? '…' : ''}`,
    )
  }
  if (c.domain_full?.length) {
    parts.push(
      `full:${c.domain_full.slice(0, 2).join(',')}${c.domain_full.length > 2 ? '…' : ''}`,
    )
  }
  if (c.domain_keyword?.length) parts.push(`kw:${c.domain_keyword.join(',')}`)
  if (c.domain_regexp?.length) parts.push(`re:${c.domain_regexp.length}条`)
  if (c.ip_cidr?.length) {
    parts.push(
      `ip:${c.ip_cidr.slice(0, 2).join(',')}${c.ip_cidr.length > 2 ? ` (+${c.ip_cidr.length - 2})` : ''}`,
    )
  }
  if (c.ports) parts.push(`port:${c.ports}`)
  if (c.network) parts.push(`net:${c.network}`)
  if (c.protocols?.length) parts.push(`proto:${c.protocols.join(',')}`)
  return parts
}

export function RouteRulesCard({
  draftRules,
  draftDefaultOut,
  outboundNameMap,
  ruleHitMap,
  warningsByRule,
  onAddRule,
  onEditRule,
  onMoveRule,
  onToggleRule,
  onRemoveRule,
}: {
  draftRules: RouteRuleDraft[]
  draftDefaultOut: string
  outboundNameMap: Map<string, string>
  ruleHitMap: Map<number, number>
  warningsByRule: Map<number, string[]>
  onAddRule: () => void
  onEditRule: (idx: number) => void
  onMoveRule: (from: number, to: number) => void
  onToggleRule: (idx: number) => void
  onRemoveRule: (idx: number) => void
}) {
  const [dragIndex, setDragIndex] = useState<number | null>(null)

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>分流规则（{draftRules.length}）</CardTitle>
          <CardDescription>拖拽左侧手柄或悬停使用上移/下移按钮调整优先级</CardDescription>
        </div>
        <Button variant="outline" size="sm" onClick={onAddRule}>
          <Plus />
          添加规则
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {draftRules.length === 0 ? (
          <div className="py-8 text-center text-[13px] text-muted-foreground">
            暂无分流规则，所有流量将走默认出站「{outboundNameMap.get(draftDefaultOut) ?? draftDefaultOut}」。可点击上方模板或「添加规则」。
          </div>
        ) : (
          draftRules.map((rule, idx) => {
            const condParts = summarizeConditions(rule.conditions)
            const hits = rule.id ? ruleHitMap.get(rule.id) ?? 0 : 0
            const warnNodes = rule.id ? warningsByRule.get(rule.id) : undefined
            return (
              <div
                key={`${rule.id ?? 'new'}-${idx}`}
                draggable
                onDragStart={() => setDragIndex(idx)}
                onDragOver={(e) => e.preventDefault()}
                onDrop={() => {
                  if (dragIndex !== null) onMoveRule(dragIndex, idx)
                  setDragIndex(null)
                }}
                className={cn(
                  'group flex flex-col gap-2 rounded-[8px] border border-border bg-card p-3 transition-colors sm:flex-row sm:items-center sm:justify-between',
                  !rule.enabled && 'opacity-55 bg-muted/40',
                )}
              >
                <div className="flex items-start gap-2.5 min-w-0">
                  <span
                    className="mt-0.5 cursor-grab text-muted-subtle hover:text-foreground"
                    title="拖拽排序"
                  >
                    <GripVertical className="size-4" />
                  </span>
                  <span className="tabular-mono mt-0.5 text-[11.5px] font-semibold text-muted-foreground">
                    #{idx + 1}
                  </span>
                  <div className="flex flex-col gap-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge
                        variant={
                          rule.outbound === 'block'
                            ? 'destructive'
                            : rule.outbound === 'direct'
                              ? 'success'
                              : 'teal'
                        }
                      >
                        {outboundNameMap.get(rule.outbound) ?? rule.outbound}
                      </Badge>
                      {rule.remark ? (
                        <span className="text-[13px] font-medium text-foreground">
                          {rule.remark}
                        </span>
                      ) : null}
                      {hits > 0 ? (
                        <span className="tabular-mono text-[11px] text-muted-foreground">
                          命中 {hits.toLocaleString()} 次
                        </span>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {condParts.map((p, pi) => (
                        <span
                          key={pi}
                          className="tabular-mono rounded border border-border bg-muted/60 px-1.5 py-0.5 text-[11px] text-foreground-secondary"
                        >
                          {p}
                        </span>
                      ))}
                    </div>
                    {warnNodes && warnNodes.length > 0 && (
                      <div className="flex items-center gap-1.5 text-[12px] text-warning">
                        <AlertTriangle className="size-3.5 shrink-0" />
                        <span>在 {warnNodes.join('、')} 上不可用，已跳过</span>
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex items-center justify-end gap-1.5 shrink-0">
                  <div className="flex items-center gap-0.5 opacity-35 transition-opacity group-hover:opacity-100 focus-within:opacity-100">
                    <Button
                      variant="ghost"
                      size="xs"
                      disabled={idx === 0}
                      aria-label="上移规则"
                      onClick={() => onMoveRule(idx, idx - 1)}
                    >
                      <ArrowUp className="size-3.5" />
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      disabled={idx === draftRules.length - 1}
                      aria-label="下移规则"
                      onClick={() => onMoveRule(idx, idx + 1)}
                    >
                      <ArrowDown className="size-3.5" />
                    </Button>
                  </div>
                  <Switch
                    checked={rule.enabled}
                    onChange={() => onToggleRule(idx)}
                    ariaLabel={rule.enabled ? '停用此规则' : '启用此规则'}
                  />
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    title="编辑规则"
                    aria-label="编辑规则"
                    onClick={() => onEditRule(idx)}
                  >
                    <Pencil className="size-3.5" />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    title="删除规则"
                    aria-label="删除规则"
                    className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                    onClick={() => onRemoveRule(idx)}
                  >
                    <Trash2 className="size-3.5" />
                  </Button>
                </div>
              </div>
            )
          })
        )}
      </CardContent>
    </Card>
  )
}
