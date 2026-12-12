import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, Check, Play, X } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import {
  formatRealityProbeApiError,
  PROBE_ERROR_ZH,
  useRealityCandidates,
  useRunRealityProbe,
  type RealityCheck,
} from '@/api/probes'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TwoLineCell } from '@/components/ui/table'
import { cn } from '@/lib/utils'

interface RealityProbeDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  defaultNodeId?: number
  currentDest?: string
  onSelectTarget: (target: string, domain: string) => void
}

function extractDomain(target: string): string {
  const s = target.trim()
  if (s.startsWith('[')) {
    const end = s.indexOf(']')
    return end > 0 ? s.slice(1, end) : s
  }
  const idx = s.lastIndexOf(':')
  return idx > 0 ? s.slice(0, idx) : s
}

function BoolIcon({ ok }: { ok: boolean }) {
  return ok ? (
    <span className="inline-flex items-center justify-center text-success" title="通过">
      <Check className="size-3.5" />
    </span>
  ) : (
    <span className="inline-flex items-center justify-center text-muted-subtle" title="未通过">
      <X className="size-3.5" />
    </span>
  )
}

export function RealityProbeDialog({
  open,
  onOpenChange,
  defaultNodeId,
  currentDest,
  onSelectTarget,
}: RealityProbeDialogProps) {
  const nodesQ = useNodes()
  const candidatesQ = useRealityCandidates({ enabled: open })
  const runProbeMut = useRunRealityProbe()

  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const candidates = useMemo(() => candidatesQ.data?.candidates ?? [], [candidatesQ.data?.candidates])

  const [selectedNodeId, setSelectedNodeId] = useState<string>('')
  const [checkedTargets, setCheckedTargets] = useState<Set<string>>(new Set())
  const [manualText, setManualText] = useState('')
  const [results, setResults] = useState<RealityCheck[] | null>(null)
  const [errorMsg, setErrorMsg] = useState('')
  const initRef = useRef(false)

  useEffect(() => {
    if (!open) {
      initRef.current = false
      setResults(null)
      setErrorMsg('')
      setSelectedNodeId('')
      return
    }
    if (initRef.current) return
    initRef.current = true
    setErrorMsg('')
    const fallbackNode = defaultNodeId ?? nodes.find((n) => n.online)?.id ?? nodes[0]?.id ?? 0
    setSelectedNodeId(fallbackNode ? String(fallbackNode) : '')
    setManualText(currentDest?.trim() || '')
  }, [open, defaultNodeId, currentDest, nodes])

  // 若弹窗打开瞬间 nodes 尚未加载完成，等首次到达时自动补选默认节点（不覆盖用户后续选择）
  useEffect(() => {
    if (!open || selectedNodeId || nodes.length === 0) return
    const fallbackNode = defaultNodeId ?? nodes.find((n) => n.online)?.id ?? nodes[0]?.id ?? 0
    if (fallbackNode) {
      setSelectedNodeId(String(fallbackNode))
    }
  }, [open, selectedNodeId, defaultNodeId, nodes])

  useEffect(() => {
    if (open && candidates.length > 0 && checkedTargets.size === 0) {
      setCheckedTargets(new Set(candidates.slice(0, 6).map((c) => c.target)))
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, candidates.length])

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === Number(selectedNodeId)) ?? null,
    [nodes, selectedNodeId],
  )
  const isNodeOffline = Boolean(selectedNode && !selectedNode.online)

  const nodeOptions = useMemo(
    () =>
      nodes.map((n) => ({
        value: String(n.id),
        label: n.online ? n.name : `${n.name}（离线）`,
      })),
    [nodes],
  )

  const toggleCandidate = (target: string) => {
    setCheckedTargets((prev) => {
      const next = new Set(prev)
      if (next.has(target)) next.delete(target)
      else next.add(target)
      return next
    })
  }

  const buildTargetList = (): string[] => {
    const set = new Set<string>()
    for (const t of checkedTargets) {
      if (t.trim()) set.add(t.trim())
    }
    for (const raw of manualText.split(/[\n,]+/)) {
      const t = raw.trim()
      if (t) set.add(t)
    }
    return Array.from(set)
  }

  const handleRunProbe = async () => {
    const nid = Number(selectedNodeId)
    if (!nid) {
      setErrorMsg('请选择检测节点')
      return
    }
    if (isNodeOffline) {
      setErrorMsg('所选检测节点当前离线，请切换在线节点后再试')
      return
    }
    const targets = buildTargetList()
    if (targets.length === 0) {
      setErrorMsg('请至少勾选或输入一个候选目标')
      return
    }
    if (targets.length > 32) {
      setErrorMsg('单次最多检测 32 个目标，请精简后重试')
      return
    }
    setErrorMsg('')
    try {
      const res = await runProbeMut.mutateAsync({ nodeId: nid, targets })
      setResults(res.reality)
      const okCount = res.reality.filter((r) => r.suitable).length
      toast.success(`检测完成：${okCount} / ${res.reality.length} 个目标适合作为 REALITY 伪装目标`)
    } catch (err) {
      const msg = formatRealityProbeApiError(err, 'REALITY 目标检测失败')
      setErrorMsg(msg)
      toast.error(msg)
    }
  }

  const targetCount = buildTargetList().length

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="REALITY 伪装目标检测"
      description="从指定节点实测候选域名的 TLS 1.3、H2、X25519、证书匹配与握手延迟"
      wide
      className="sm:max-w-[860px]"
      footer={
        <>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
          <Button
            variant="default"
            type="button"
            disabled={runProbeMut.isPending || isNodeOffline || !selectedNodeId || targetCount === 0}
            onClick={() => void handleRunProbe()}
          >
            <Play className="size-3.5" />
            {runProbeMut.isPending ? '检测中（最多 30 秒）…' : `开始检测（${targetCount} 个）`}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {/* Node selector */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label>执行检测的节点</Label>
            <Select
              value={selectedNodeId}
              onChange={setSelectedNodeId}
              options={nodeOptions}
              className="w-full"
              menuClassName="w-full"
              ariaLabel="选择检测节点"
            />
          </div>
          <div className="flex items-end">
            {isNodeOffline ? (
              <div className="flex w-full items-center gap-2 rounded-[8px] border border-warning/40 bg-warning-soft px-3 py-2 text-[12px] text-warning">
                <AlertTriangle className="size-4 shrink-0" />
                <span>当前所选节点离线，无法发起检测，请切换其他在线节点。</span>
              </div>
            ) : (
              <p className="m-0 text-[12px] text-muted-foreground">
                建议在即将部署该入站的节点上直接检测，以获得最真实的连通性与延迟。
              </p>
            )}
          </div>
        </div>

        {/* Built-in candidates */}
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Label>内置常用候选域名（勾选参与检测）</Label>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => setCheckedTargets(new Set(candidates.slice(0, 8).map((c) => c.target)))}
              >
                选前 8 个
              </Button>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => setCheckedTargets(new Set())}
              >
                清空勾选
              </Button>
            </div>
          </div>

          {candidatesQ.isLoading ? (
            <Skeleton className="h-20 w-full" />
          ) : (
            <div className="flex max-h-[132px] flex-wrap gap-1.5 overflow-y-auto rounded-[8px] border border-border bg-muted/50 p-2.5">
              {candidates.map((c) => {
                const checked = checkedTargets.has(c.target)
                return (
                  <button
                    key={c.target}
                    type="button"
                    onClick={() => toggleCandidate(c.target)}
                    className={cn(
                      'inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] transition-colors cursor-pointer',
                      checked
                        ? 'border-primary bg-primary-soft font-semibold text-primary-ink'
                        : 'border-border bg-card text-foreground-secondary hover:bg-accent',
                    )}
                  >
                    <span className="tabular-mono">{c.domain}</span>
                  </button>
                )
              })}
            </div>
          )}
        </div>

        {/* Manual input */}
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="reality-probe-manual">手动输入候选（可选，每行或逗号分隔，默认端口 443）</Label>
          <textarea
            id="reality-probe-manual"
            rows={2}
            value={manualText}
            onChange={(e) => setManualText(e.target.value)}
            placeholder="例如：www.microsoft.com:443, www.apple.com"
            className="tabular-mono w-full rounded-[6px] border border-border-strong bg-card px-2.5 py-2 text-[12px] text-foreground placeholder:text-muted-subtle focus:border-primary focus:outline-none"
          />
        </div>

        {errorMsg && (
          <div className="rounded-[8px] border border-destructive/35 bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
            {errorMsg}
          </div>
        )}

        {/* Results table */}
        {results && (
          <div className="flex flex-col gap-2">
            <div className="flex flex-wrap items-center justify-between gap-1">
              <Label>检测结果（{results.length} 项）</Label>
              <span className="text-[11px] text-muted-foreground">
                需同时满足 TLS1.3 + H2 + X25519 + 证书匹配且无错误
              </span>
            </div>
            <div className="hidden rounded-[8px] border border-border sm:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-[26%]">目标 / IP</TableHead>
                    <TableHead className="w-[11%] whitespace-nowrap">适配</TableHead>
                    <TableHead className="w-[24%]">TLS1.3 · H2 · X25519 · 证书</TableHead>
                    <TableHead className="w-[10%] whitespace-nowrap text-right">延迟</TableHead>
                    <TableHead className="w-[19%]">提示 / 错误</TableHead>
                    <TableHead className="w-[10%] whitespace-nowrap text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {results.map((r) => {
                    const errZh = r.error ? PROBE_ERROR_ZH[r.error] ?? r.error : ''
                    const checks = [
                      { label: '1.3', ok: r.tls13 },
                      { label: 'H2', ok: r.h2 },
                      { label: 'X25519', ok: r.x25519 },
                      { label: '证书', ok: r.cert_match },
                    ]
                    return (
                      <TableRow key={r.target}>
                        <TableCell>
                          <TwoLineCell
                            primary={r.target}
                            primaryClassName="tabular-mono text-[12px] font-medium"
                            secondary={r.ip || '—'}
                            secondaryClassName="tabular-mono text-[11px]"
                          />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          {r.suitable ? (
                            <Badge variant="success">适合</Badge>
                          ) : (
                            <Badge variant="destructive">不适合</Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px]">
                            {checks.map((c) => (
                              <span key={c.label} className="inline-flex items-center gap-0.5 whitespace-nowrap">
                                <BoolIcon ok={c.ok} />
                                <span className={c.ok ? 'text-foreground' : 'text-muted-foreground'}>
                                  {c.label}
                                </span>
                              </span>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-right text-[12px]">
                          {r.latency_ms > 0 ? `${r.latency_ms} ms` : '—'}
                        </TableCell>
                        <TableCell className="text-[11px]">
                          {errZh ? (
                            <span className="font-medium text-destructive">{errZh}</span>
                          ) : r.redirect ? (
                            <span
                              className="block truncate text-warning"
                              title={`3xx 跳转：${r.redirect}`}
                            >
                              跳转 → {r.redirect}
                            </span>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <Button
                            type="button"
                            variant={r.suitable ? 'default' : 'outline'}
                            size="xs"
                            onClick={() => {
                              onSelectTarget(r.target, extractDomain(r.target))
                              onOpenChange(false)
                              toast.success(`已填充回落目标 ${r.target}`)
                            }}
                          >
                            使用
                          </Button>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
            <div className="flex flex-col gap-2 sm:hidden">
              {results.map((r) => {
                const errZh = r.error ? PROBE_ERROR_ZH[r.error] ?? r.error : ''
                return (
                  <div key={r.target} className="rounded-[8px] border border-border bg-muted/40 p-2.5 text-[12px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="tabular-mono min-w-0 truncate font-semibold text-foreground" title={r.target}>
                        {r.target}
                      </span>
                      {r.suitable ? (
                        <Badge variant="success" className="shrink-0">适合</Badge>
                      ) : (
                        <Badge variant="destructive" className="shrink-0">不适合</Badge>
                      )}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-muted-foreground">
                      <span className="inline-flex items-center gap-0.5"><BoolIcon ok={r.tls13} />1.3</span>
                      <span className="inline-flex items-center gap-0.5"><BoolIcon ok={r.h2} />H2</span>
                      <span className="inline-flex items-center gap-0.5"><BoolIcon ok={r.x25519} />X25519</span>
                      <span className="inline-flex items-center gap-0.5"><BoolIcon ok={r.cert_match} />证书</span>
                      <span className="tabular-mono ml-auto">{r.latency_ms > 0 ? `${r.latency_ms} ms` : '—'}</span>
                    </div>
                    {errZh && <div className="mt-1 text-[11px] text-destructive">{errZh}</div>}
                    <div className="mt-2 flex items-center justify-between gap-2">
                      <span className="tabular-mono truncate text-[11px] text-muted-foreground">{r.ip || '—'}</span>
                      <Button
                        type="button"
                        variant={r.suitable ? 'default' : 'outline'}
                        size="xs"
                        onClick={() => {
                          onSelectTarget(r.target, extractDomain(r.target))
                          onOpenChange(false)
                          toast.success(`已填充回落目标 ${r.target}`)
                        }}
                      >
                        使用
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>
    </Dialog>
  )
}
