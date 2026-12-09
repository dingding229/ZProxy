import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { ArrowLeftRight } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useCreateInboundRelays, useRelayPortSuggest } from '@/api/forwards'
import type { Inbound } from '@/api/types'
import { getProtocolMeta } from '@/lib/protocols'
import {
  deriveRelayNetwork,
  formatPortRange,
  formatRelayApiError,
  getInboundPortRange,
} from '@/lib/relays'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Badge } from '@/components/ui/badge'

interface AddRelayDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  inbound: Inbound
  landingNodeName: string
  landingNodeAddress?: string
  presetRelayNodeId?: number
}

export function AddRelayDialog({
  open,
  onOpenChange,
  inbound,
  landingNodeName,
  landingNodeAddress,
  presetRelayNodeId,
}: AddRelayDialogProps) {
  const nodesQ = useNodes()
  const candidates = useMemo(
    () => (nodesQ.data ?? []).filter((n) => n.id !== inbound.node_id),
    [nodesQ.data, inbound.node_id],
  )
  const candidateIds = useMemo(() => candidates.map((n) => n.id), [candidates])

  const suggestQ = useRelayPortSuggest(inbound.id, candidateIds, {
    enabled: open && candidateIds.length > 0,
  })
  const createMut = useCreateInboundRelays(inbound.id)

  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set())
  const [ports, setPorts] = useState<Record<number, string>>({})
  const [listen, setListen] = useState('::')
  const [errorMsg, setErrorMsg] = useState('')

  const portRange = useMemo(() => getInboundPortRange(inbound), [inbound])
  const defaultStartPort = portRange?.start ?? (inbound.port || 18443)

  const suggestionMap = useMemo(() => {
    const m = new Map<number, { port: number; portEnd?: number; conflictAvoided: boolean }>()
    for (const s of suggestQ.data?.suggestions ?? []) {
      m.set(s.node_id, {
        port: s.port,
        portEnd: s.port_end,
        conflictAvoided: Boolean(s.conflict_avoided),
      })
    }
    return m
  }, [suggestQ.data?.suggestions])

  useEffect(() => {
    if (!open) return
    setErrorMsg('')
    setListen('::')
    const initial = new Set<number>()
    if (presetRelayNodeId && candidates.some((c) => c.id === presetRelayNodeId)) {
      initial.add(presetRelayNodeId)
    } else if (candidates.length > 0) {
      const firstOnline = candidates.find((c) => c.online) ?? candidates[0]
      initial.add(firstOnline.id)
    }
    setSelectedIds(initial)
    const initPorts: Record<number, string> = {}
    for (const c of candidates) {
      const sug = suggestionMap.get(c.id)
      initPorts[c.id] = String(sug?.port ?? defaultStartPort)
    }
    setPorts(initPorts)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, inbound.id, presetRelayNodeId, candidates.length])

  useEffect(() => {
    if (!open || suggestionMap.size === 0) return
    setPorts((prev) => {
      const next = { ...prev }
      for (const [nid, sug] of suggestionMap.entries()) {
        if (!next[nid] || next[nid] === String(defaultStartPort)) {
          next[nid] = String(sug.port)
        }
      }
      return next
    })
  }, [open, suggestionMap, defaultStartPort])

  const toggleNode = (id: number) => {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const derivedNet = deriveRelayNetwork(inbound)
  const protoLabel = getProtocolMeta(inbound.protocol).label

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const picked = candidates.filter((c) => selectedIds.has(c.id))
    if (picked.length === 0) {
      setErrorMsg('请至少选择一个中转节点')
      return
    }
    const items: Array<{ node_id: number; port?: number; listen?: string }> = []
    for (const cn of picked) {
      const rawPort = (ports[cn.id] ?? '').trim()
      const pNum = rawPort === '' ? 0 : Number(rawPort)
      if (!Number.isInteger(pNum) || pNum < 0 || pNum > 65535) {
        setErrorMsg(`节点「${cn.name}」的监听端口须为 0（自动）或 1–65535 的整数`)
        return
      }
      if (portRange && pNum > 0 && pNum + portRange.span - 1 > 65535) {
        const maxStart = 65535 - portRange.span + 1
        setErrorMsg(
          `节点「${cn.name}」的起始端口 ${pNum} 加上跨度 ${portRange.span} 超出 65535（最大起点 ${maxStart}）`,
        )
        return
      }
      items.push({
        node_id: cn.id,
        port: pNum,
        listen: listen.trim() || '::',
      })
    }
    setErrorMsg('')
    try {
      await createMut.mutateAsync({ items })
      toast.success(`已为「${inbound.tag}」创建 ${items.length} 个中转入口`)
      onOpenChange(false)
    } catch (err) {
      setErrorMsg(formatRelayApiError(err, '创建中转入口失败'))
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={`添加中转入口 · ${inbound.tag}`}
      wide
      footer={
        <>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button
            type="submit"
            form="add-relay-form"
            disabled={createMut.isPending || selectedIds.size === 0}
          >
            {createMut.isPending ? '创建中...' : `创建 ${selectedIds.size} 个中转入口`}
          </Button>
        </>
      }
    >
      <form id="add-relay-form" onSubmit={handleSubmit} className="flex flex-col gap-4" noValidate>
        <div className="flex items-start gap-2.5 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2.5 text-[12px] leading-relaxed text-primary-ink">
          <ArrowLeftRight className="mt-0.5 size-4 shrink-0" />
          <div>
            <div>
              落地入站：
              <strong>
                {landingNodeName} · {protoLabel}{' '}
                {portRange
                  ? `${portRange.start}–${portRange.end}（共 ${portRange.span} 个端口）`
                  : `:${inbound.port}`}
              </strong>
              （<span className="tabular-mono">{inbound.tag}</span>）
            </div>
            <div className="mt-0.5 opacity-85">
              {landingNodeAddress && (
                <>
                  锁定目标{' '}
                  <span className="tabular-mono">
                    {landingNodeAddress}:
                    {portRange ? `${portRange.start}–${portRange.end}` : inbound.port}
                  </span>{' '}
                  ·{' '}
                </>
              )}
              自动推导协议 <span className="tabular-mono">{derivedNet.toUpperCase()}</span> · 健康检查默认开启
            </div>
            {portRange && (
              <div className="mt-1 opacity-90">
                每个用户的中转端口 = 起点 + (用户落地端口 − 落地起点)
              </div>
            )}
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <Label>
            {portRange
              ? '选择中转节点（可多选，逐个设置起始端口，结束端口按跨度自动计算）'
              : '选择中转节点（可多选，逐个设置监听端口）'}
          </Label>
          {candidates.length === 0 ? (
            <div className="rounded-[8px] border border-border bg-muted px-3 py-6 text-center text-[13px] text-muted-foreground">
              暂无其他可用节点作为中转机（中转节点不能是落地节点自身）
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              {candidates.map((cn) => {
                const checked = selectedIds.has(cn.id)
                const sug = suggestionMap.get(cn.id)
                const portVal = ports[cn.id] ?? String(defaultStartPort)
                const parsedStart = Number(portVal)
                const computedEnd =
                  portRange && Number.isInteger(parsedStart) && parsedStart >= 1
                    ? parsedStart + portRange.span - 1
                    : 0
                const rangeInvalid = portRange !== null && computedEnd > 65535
                return (
                  <div
                    key={cn.id}
                    className={`flex flex-wrap items-center justify-between gap-3 rounded-[8px] border px-3 py-2.5 transition-colors ${
                      checked
                        ? 'border-primary bg-primary-soft/60'
                        : 'border-border bg-muted'
                    }`}
                  >
                    <label className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleNode(cn.id)}
                        className="mt-0.5 size-4 accent-[var(--primary)]"
                      />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-[13px] font-semibold text-foreground">{cn.name}</span>
                          {cn.online ? (
                            <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                              在线
                            </Badge>
                          ) : (
                            <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                              离线
                            </Badge>
                          )}
                        </div>
                        <div className="tabular-mono text-[11px] text-muted-foreground">
                          {cn.address}
                        </div>
                        {!cn.online && (
                          <div className="mt-0.5 text-[11px] text-warning">
                            节点离线，创建后待上线生效
                          </div>
                        )}
                        {sug?.conflictAvoided && (
                          <div className="mt-0.5 text-[11px] text-primary-ink">
                            原端口{portRange ? '段' : ''}被占用，已顺延至{' '}
                            <span className="tabular-mono">
                              {portRange
                                ? formatPortRange(
                                    sug.port,
                                    sug.portEnd ?? sug.port + portRange.span - 1,
                                  )
                                : sug.port}
                            </span>
                          </div>
                        )}
                      </div>
                    </label>

                    <div className="flex shrink-0 flex-col items-end gap-1">
                      <div className="flex items-center gap-1.5">
                        <span className="text-[12px] text-muted-foreground">
                          {portRange ? '起始端口' : '端口'}
                        </span>
                        <Input
                          type="number"
                          min={1}
                          max={portRange ? 65535 - portRange.span + 1 : 65535}
                          disabled={!checked}
                          className="tabular-mono w-[92px] text-center"
                          value={portVal}
                          onChange={(e) =>
                            setPorts((prev) => ({ ...prev, [cn.id]: e.target.value }))
                          }
                        />
                      </div>
                      {portRange && (
                        <div
                          className={`tabular-mono text-[11px] ${
                            rangeInvalid ? 'text-destructive' : 'text-muted-foreground'
                          }`}
                        >
                          {computedEnd > 0
                            ? rangeInvalid
                              ? `${parsedStart}–${computedEnd}（超出 65535）`
                              : `${parsedStart}–${computedEnd}（共 ${portRange.span} 个）`
                            : `共 ${portRange.span} 个端口`}
                        </div>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
          {errorMsg && <p className="text-[12px] text-destructive">{errorMsg}</p>}
        </div>

        <details
          open={listen !== '::'}
          className="rounded-[8px] border border-border bg-muted px-3 py-2.5"
        >
          <summary className="flex cursor-pointer list-none items-center justify-between text-[13px] font-semibold text-foreground-secondary">
            <span>高级选项（监听 IP）</span>
            <span className="tabular-mono text-[12px] font-normal text-muted-foreground">
              当前 {listen || '::'} ▾
            </span>
          </summary>
          <div className="mt-2.5 border-t border-border pt-2.5 flex flex-col gap-1.5">
            <Label htmlFor="rp-listen">监听 IP</Label>
            <Input
              id="rp-listen"
              className="tabular-mono"
              value={listen}
              onChange={(e) => setListen(e.target.value)}
              placeholder="::"
            />
            <p className="text-[11px] text-muted-foreground">默认 :: 监听全部 IPv4/IPv6 地址</p>
          </div>
        </details>
      </form>
    </Dialog>
  )
}
