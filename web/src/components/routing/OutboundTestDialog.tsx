import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, CheckCircle2, Globe, Loader2, Play, XCircle } from 'lucide-react'
import {
  formatRoutingError,
  useTestOutbound,
  type OutboundItem,
  type OutboundTestResult,
} from '@/api/routing'
import { useNodes } from '@/api/nodes'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'

export function OutboundTestDialog({
  outbound,
  onClose,
}: {
  outbound: OutboundItem | null
  onClose: () => void
}) {
  const { data: nodes = [] } = useNodes()
  const testOutbound = useTestOutbound()

  const [nodeId, setNodeId] = useState('')
  const [testUrl, setTestUrl] = useState('')
  const [result, setResult] = useState<OutboundTestResult | null>(null)
  const [errMsg, setErrMsg] = useState('')

  const initOutboundIdRef = useRef<number | null>(null)

  useEffect(() => {
    const curId = outbound?.id ?? null
    if (curId === null) {
      initOutboundIdRef.current = null
      return
    }
    if (initOutboundIdRef.current !== curId) {
      initOutboundIdRef.current = curId
      setResult(null)
      setErrMsg('')
      setTestUrl('')
      if (outbound?.node_id) {
        setNodeId(String(outbound.node_id))
      } else {
        const online = nodes.find((n) => n.online) ?? nodes[0]
        setNodeId(online ? String(online.id) : '')
      }
      return
    }
    // 同一出站打开期间，仅在尚未选中节点且 nodes 首次加载完成时补全默认节点，不清空结果或用户输入
    if (!nodeId && !outbound?.node_id && nodes.length > 0) {
      const online = nodes.find((n) => n.online) ?? nodes[0]
      if (online) setNodeId(String(online.id))
    }
  }, [outbound?.id, outbound?.node_id, nodes, nodeId])

  const nodeOptions: SelectOption[] = useMemo(
    () =>
      nodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        badge: n.online ? '在线' : '离线',
      })),
    [nodes],
  )

  const handleRun = async () => {
    if (!outbound) return
    const nid = Number(nodeId)
    if (!nid) {
      setErrMsg('请先选择执行测试的服务器')
      return
    }
    setErrMsg('')
    setResult(null)
    try {
      const res = await testOutbound.mutateAsync({
        id: outbound.id,
        node_id: nid,
        url: testUrl.trim() || undefined,
      })
      setResult(res)
    } catch (err) {
      setErrMsg(formatRoutingError(err))
    }
  }

  return (
    <Dialog
      open={Boolean(outbound)}
      onOpenChange={(o) => {
        if (!o) onClose()
      }}
      title={outbound ? `出站连通性测试 · ${outbound.name}` : '出站测试'}
      description={outbound ? `通过指定服务器实际发起出口请求，验证 ${outbound.tag} 可用性与出口 IP` : undefined}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            关闭
          </Button>
          <Button
            variant="default"
            disabled={!nodeId || testOutbound.isPending}
            onClick={() => void handleRun()}
          >
            {testOutbound.isPending ? <Loader2 className="animate-spin" /> : <Play />}
            开始测试
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <div className="flex flex-col gap-1.5">
          <Label>执行测试的服务器</Label>
          <Select
            value={nodeId}
            onChange={setNodeId}
            options={nodeOptions}
            disabled={Boolean(outbound?.node_id)}
            placeholder="选择服务器"
          />
          {outbound?.node_id ? (
            <span className="text-[11.5px] text-muted-foreground">
              该出站已绑定到此服务器，将直接从该服务器发起测试。
            </span>
          ) : null}
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="ob-test-url">测试目标 URL（可选）</Label>
          <Input
            id="ob-test-url"
            className="tabular-mono"
            value={testUrl}
            onChange={(e) => setTestUrl(e.target.value)}
            placeholder="留空使用 Agent 默认探测地址（返回出口 IP 与地区）"
          />
        </div>

        {errMsg && (
          <div className="flex items-start gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3.5 py-2.5 text-[12.5px] text-destructive">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>{errMsg}</span>
          </div>
        )}

        {result && (
          <div
            className={
              result.ok
                ? 'flex flex-col gap-2 rounded-[8px] border border-success-border bg-success-soft p-3.5'
                : 'flex flex-col gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft p-3.5'
            }
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[13.5px] font-semibold">
                {result.ok ? (
                  <>
                    <CheckCircle2 className="size-4 text-success" />
                    <span className="text-success">测试通过</span>
                  </>
                ) : (
                  <>
                    <XCircle className="size-4 text-destructive" />
                    <span className="text-destructive">测试失败</span>
                  </>
                )}
              </div>
              {typeof result.latency_ms === 'number' && result.latency_ms > 0 ? (
                <Badge variant={result.ok ? 'success' : 'default'} className="tabular-mono">
                  {result.latency_ms} ms
                </Badge>
              ) : null}
            </div>
            {result.ok ? (
              <div className="tabular-mono flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px] text-foreground">
                <span className="inline-flex items-center gap-1.5">
                  <Globe className="size-3.5 text-muted-foreground" />
                  出口 IP：{result.exit_ip || '—'}
                </span>
                {result.exit_loc ? <span>地区：{result.exit_loc}</span> : null}
                {result.status ? <span>HTTP {result.status}</span> : null}
              </div>
            ) : (
              <div className="text-[12.5px] text-destructive">
                {result.error || '未能连通目标地址'}
              </div>
            )}
          </div>
        )}
      </div>
    </Dialog>
  )
}
