import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Loader2,
  MinusCircle,
  RefreshCw,
  Stethoscope,
  XCircle,
} from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import {
  useNodeDiag,
  useRunNodeDiag,
  type DiagItem,
  type NodeDiagResult,
  type NodeItem,
} from '@/api/nodes'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'

const CATEGORY_ORDER = [
  'env',
  'resource',
  'inbound',
  'snell_audit',
  'accesslog',
  'geodata',
  'cert',
] as const

const CATEGORY_LABELS: Record<string, string> = {
  env: '运行环境',
  resource: '系统资源',
  inbound: '入站与进程',
  snell_audit: 'Snell 审计',
  accesslog: '访问日志',
  geodata: 'GeoData',
  cert: '入站证书',
}

function statusBadge(status: string) {
  switch (status) {
    case 'ok':
      return (
        <Badge variant="success" className="gap-1">
          <CheckCircle2 className="size-3" />
          正常
        </Badge>
      )
    case 'warn':
      return (
        <Badge variant="warning" className="gap-1">
          <AlertTriangle className="size-3" />
          警告
        </Badge>
      )
    case 'fail':
      return (
        <Badge variant="destructive" className="gap-1">
          <XCircle className="size-3" />
          失败
        </Badge>
      )
    default:
      return (
        <Badge variant="default" className="gap-1 text-muted-foreground">
          <MinusCircle className="size-3" />
          跳过
        </Badge>
      )
  }
}

function formatPlainTextReport(node: NodeItem, res: NodeDiagResult): string {
  const lines: string[] = [
    `=== ZProxy 节点自检报告 ===`,
    `节点：${node.name} (#${node.id})`,
    `地址：${node.address || '—'}`,
    `Agent：${node.agent_version || '—'}`,
    `检测时间：${fmtTime(res.checked_at)}（耗时 ${res.duration_ms} ms）`,
    `汇总：${res.summary.ok} 项正常 / ${res.summary.warn} 警告 / ${res.summary.fail} 失败${res.summary.skip > 0 ? ` / ${res.summary.skip} 跳过` : ''}`,
    '',
  ]

  const groups = groupDiagItems(res.items)
  for (const g of groups) {
    lines.push(`[${g.label}]`)
    for (const it of g.items) {
      const tag = it.status.toUpperCase()
      lines.push(`  [${tag}] ${it.name} (${it.duration_ms}ms): ${it.detail}`)
      if (it.hint) {
        lines.push(`         建议：${it.hint}`)
      }
    }
    lines.push('')
  }
  return lines.join('\n').trim()
}

function groupDiagItems(items: DiagItem[]): Array<{ key: string; label: string; items: DiagItem[] }> {
  const map = new Map<string, DiagItem[]>()
  for (const it of items) {
    const key = it.category || 'other'
    const list = map.get(key)
    if (list) {
      list.push(it)
    } else {
      map.set(key, [it])
    }
  }
  const ordered: Array<{ key: string; label: string; items: DiagItem[] }> = []
  for (const k of CATEGORY_ORDER) {
    const list = map.get(k)
    if (list && list.length > 0) {
      ordered.push({ key: k, label: CATEGORY_LABELS[k] ?? k, items: list })
      map.delete(k)
    }
  }
  for (const [k, list] of map.entries()) {
    ordered.push({ key: k, label: CATEGORY_LABELS[k] ?? k, items: list })
  }
  return ordered
}

export function NodeDiagDialog({
  open,
  onOpenChange,
  node,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  node: NodeItem
}) {
  const supportsDiag = Boolean(node.capabilities?.includes('diag.v1'))
  const cacheQ = useNodeDiag(node.id, { enabled: open })
  const runDiag = useRunNodeDiag(node.id)
  const [copied, setCopied] = useState(false)
  const [runError, setRunError] = useState<string | null>(null)
  const autoTriggeredRef = useRef(false)

  const result = runDiag.data ?? cacheQ.data?.result ?? null

  const triggerDiag = async () => {
    setRunError(null)
    try {
      await runDiag.mutateAsync(undefined)
    } catch (err) {
      const msg =
        err instanceof ApiError
          ? err.code === 'agent_upgrade_required'
            ? '当前节点 Agent 版本不支持自检，请先升级 Agent。'
            : err.code === 'node_offline'
              ? '节点当前离线，无法执行自检。'
              : err.message
          : err instanceof Error
            ? err.message
            : '执行节点自检失败'
      setRunError(msg)
      toast.error(msg)
    }
  }

  useEffect(() => {
    if (!open) {
      autoTriggeredRef.current = false
      setRunError(null)
      return
    }
    if (
      !autoTriggeredRef.current &&
      supportsDiag &&
      node.online &&
      cacheQ.isFetched &&
      !cacheQ.data?.result &&
      !runDiag.isPending
    ) {
      autoTriggeredRef.current = true
      void triggerDiag()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, supportsDiag, node.online, cacheQ.isFetched, cacheQ.data?.result])

  const groups = useMemo(() => (result ? groupDiagItems(result.items) : []), [result])

  const handleCopy = async () => {
    if (!result) return
    try {
      await navigator.clipboard.writeText(formatPlainTextReport(node, result))
      setCopied(true)
      toast.success('已复制自检报告')
      window.setTimeout(() => setCopied(false), 1600)
    } catch {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      className="sm:max-w-[740px]"
      title={`节点自检 · ${node.name}`}
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <div className="text-[12px] text-muted-foreground">
            {result ? `最近检测：${fmtTime(result.checked_at)}（${result.duration_ms} ms）` : '仅执行只读检查，不修改节点配置'}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {result && (
              <Button type="button" variant="outline" size="sm" onClick={() => void handleCopy()}>
                {copied ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                {copied ? '已复制' : '复制报告'}
              </Button>
            )}
            <Button
              type="button"
              variant="default"
              size="sm"
              disabled={!supportsDiag || !node.online || runDiag.isPending}
              onClick={() => void triggerDiag()}
            >
              {runDiag.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
              {runDiag.isPending ? '检测中…' : '重新检测'}
            </Button>
          </div>
        </div>
      }
    >
      <div className="flex flex-col gap-4">
        {!supportsDiag && (
          <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-3 text-[13px] text-warning-ink">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <div>
              <div className="font-semibold">当前节点 Agent 不支持一键自检</div>
              <div className="mt-0.5 text-[12px]">
                节点当前版本为 <span className="tabular-mono font-medium">{node.agent_version || '未知'}</span>，尚未声明{' '}
                <span className="tabular-mono">diag.v1</span> 能力。请先在「设置 → Agent 版本与升级」中升级 Agent。
              </div>
            </div>
          </div>
        )}

        {supportsDiag && !node.online && (
          <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px] text-destructive">
            <XCircle className="mt-0.5 size-4 shrink-0" />
            <div>
              <div className="font-semibold">节点当前离线</div>
              <div className="mt-0.5 text-[12px]">无法发起新的自检；若下方有内容，为离线前最近一次内存缓存结果。</div>
            </div>
          </div>
        )}

        {runError && (
          <div className="flex items-start gap-2.5 rounded-[10px] border border-destructive-border bg-destructive-soft px-4 py-3 text-[13px] text-destructive">
            <XCircle className="mt-0.5 size-4 shrink-0" />
            <div className="min-w-0 break-words">{runError}</div>
          </div>
        )}

        {runDiag.isPending && !result && (
          <div className="flex flex-col items-center justify-center gap-2.5 py-10 text-muted-foreground">
            <Loader2 className="size-6 animate-spin text-primary" />
            <div className="text-[13px]">正在向节点发起只读自检（最长约 20 秒）…</div>
          </div>
        )}

        {!runDiag.isPending && !result && supportsDiag && node.online && !runError && (
          <div className="flex flex-col items-center justify-center gap-2.5 py-8 text-center text-muted-foreground">
            <Stethoscope className="size-7 opacity-60" />
            <div className="text-[13px]">尚未执行自检，点击下方「重新检测」开始检查节点状态。</div>
          </div>
        )}

        {result && (
          <>
            {/* 汇总栏 */}
            <div className="flex flex-wrap items-center gap-2 rounded-[8px] border border-border bg-muted px-3.5 py-2.5 text-[13px]">
              <span className="font-semibold text-foreground">检测汇总：</span>
              <Badge variant="success">{result.summary.ok} 项正常</Badge>
              <Badge variant={result.summary.warn > 0 ? 'warning' : 'default'}>{result.summary.warn} 警告</Badge>
              <Badge variant={result.summary.fail > 0 ? 'destructive' : 'default'}>{result.summary.fail} 失败</Badge>
              {result.summary.skip > 0 && (
                <Badge variant="default" className="text-muted-foreground">
                  {result.summary.skip} 跳过
                </Badge>
              )}
            </div>

            {/* 按分类分组展示 */}
            <div className="flex max-h-[55vh] flex-col gap-3.5 overflow-y-auto pr-0.5">
              {groups.map((g) => (
                <section key={g.key} className="flex flex-col gap-2">
                  <h4 className="m-0 text-[12.5px] font-semibold text-muted-foreground">{g.label}</h4>
                  <div className="flex flex-col divide-y divide-border rounded-[8px] border border-border bg-card">
                    {g.items.map((it) => (
                      <div key={it.id} className="flex flex-col gap-1.5 px-3.5 py-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-2">
                            {statusBadge(it.status)}
                            <span className="text-[13px] font-medium text-foreground">{it.name}</span>
                          </div>
                          <span className="tabular-mono shrink-0 text-[11px] text-muted-foreground">
                            {it.duration_ms} ms
                          </span>
                        </div>
                        <div className="text-[12.5px] text-foreground-secondary break-words">{it.detail}</div>
                        {it.hint && (it.status === 'warn' || it.status === 'fail') && (
                          <div
                            className={
                              it.status === 'fail'
                                ? 'rounded-[6px] border border-destructive-border bg-destructive-soft px-2.5 py-1.5 text-[12px] text-destructive break-words'
                                : 'rounded-[6px] border border-warning-border bg-warning-soft px-2.5 py-1.5 text-[12px] text-warning-ink break-words'
                            }
                          >
                            建议：{it.hint}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </section>
              ))}
            </div>
          </>
        )}
      </div>
    </Dialog>
  )
}
