import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { AlertTriangle } from 'lucide-react'
import { toast } from 'sonner'
import { useNodes } from '@/api/nodes'
import { useNodeInbounds } from '@/api/inbounds'
import { useForwards } from '@/api/forwards'
import {
  COMMON_PROBE_PRESETS,
  useCreateProbeTarget,
  useUpdateProbeTarget,
  type ProbeKind,
  type ProbeTarget,
} from '@/api/probes'
import { ApiError } from '@/api/http'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'

export function ProbeTargetDialog({
  open,
  onOpenChange,
  existing,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  existing: ProbeTarget | null
}) {
  const nodesQ = useNodes()
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const createMut = useCreateProbeTarget()
  const updateMut = useUpdateProbeTarget()

  const [kind, setKind] = useState<ProbeKind>('node')
  const [name, setName] = useState('')
  const [nodeId, setNodeId] = useState<string>('')
  const [port, setPort] = useState<string>('')
  const [addr, setAddr] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [errMsg, setErrMsg] = useState('')

  const numericNodeId = kind === 'node' ? Number(nodeId) : 0
  const nodeInboundsQ = useNodeInbounds(numericNodeId, { enabled: open && numericNodeId > 0 })
  const nodeForwardsQ = useForwards(
    { node_id: numericNodeId },
    { enabled: open && numericNodeId > 0, refetchInterval: false },
  )

  const tcpPortOptions = useMemo(() => {
    const opts: Array<{ value: string; label: string }> = []
    const seen = new Set<number>()
    for (const ib of nodeInboundsQ.data?.inbounds ?? []) {
      if (ib.port > 0 && ib.protocol !== 'hysteria2' && !seen.has(ib.port)) {
        seen.add(ib.port)
        opts.push({ value: String(ib.port), label: `:${ib.port}（入站 ${ib.tag}）` })
      }
    }
    for (const fw of nodeForwardsQ.data?.forwards ?? []) {
      if (fw.port > 0 && (fw.network === 'tcp' || fw.network === 'tcp+udp') && !seen.has(fw.port)) {
        seen.add(fw.port)
        opts.push({ value: String(fw.port), label: `:${fw.port}（转发 ${fw.name}）` })
      }
    }
    return opts
  }, [nodeInboundsQ.data?.inbounds, nodeForwardsQ.data?.forwards])

  const { dirty: isDirty, rebaseline, rebaselineIfClean } = useModalDirty(open, {
    kind: existing ? kind : '',
    name,
    nodeId,
    port,
    addr,
    enabled,
  })

  useEffect(() => {
    if (!open) return
    setErrMsg('')
    if (existing) {
      setKind(existing.kind)
      setName(existing.name)
      setNodeId(existing.node_id ? String(existing.node_id) : '')
      setPort(existing.port ? String(existing.port) : '')
      setAddr(existing.addr)
      setEnabled(existing.enabled)
    } else {
      const firstNode = nodes[0]
      setKind('node')
      setName(firstNode ? firstNode.name : '')
      setNodeId(firstNode ? String(firstNode.id) : '')
      setPort('')
      setAddr('')
      setEnabled(true)
    }
    rebaseline()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, existing?.id, rebaseline])

  useEffect(() => {
    if (open && kind === 'node' && !port && tcpPortOptions.length > 0) {
      setPort(tcpPortOptions[0].value)
      rebaselineIfClean()
    }
  }, [open, kind, port, tcpPortOptions, rebaselineIfClean])

  const nodeOptions = useMemo(
    () => nodes.map((n) => ({ value: String(n.id), label: `${n.name} (${n.address})` })),
    [nodes],
  )

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) {
      setErrMsg('请输入目标名称')
      return
    }
    if (kind === 'node') {
      const nid = Number(nodeId)
      const pNum = Number(port)
      if (!nid) {
        setErrMsg('请选择目标节点')
        return
      }
      if (!port.trim()) {
        setErrMsg(
          tcpPortOptions.length === 0
            ? '当前节点暂无入站或转发端口，请手动填写要探测的 TCP 端口号（1–65535），或改用自定义目标'
            : '请选择或输入探测 TCP 端口（1–65535）',
        )
        return
      }
      if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) {
        setErrMsg('探测 TCP 端口须为 1–65535 之间的整数')
        return
      }
      setErrMsg('')
      try {
        if (existing) {
          await updateMut.mutateAsync({
            id: existing.id,
            req: { name: name.trim(), kind: 'node', node_id: nid, port: pNum, enabled },
          })
          toast.success('探测目标已更新')
        } else {
          await createMut.mutateAsync({
            name: name.trim(),
            kind: 'node',
            node_id: nid,
            port: pNum,
            enabled,
          })
          toast.success('探测目标已创建并下发')
        }
        onOpenChange(false)
      } catch (err) {
        setErrMsg(err instanceof ApiError ? err.message : '保存探测目标失败')
      }
    } else {
      const cleanAddr = addr.trim()
      if (!cleanAddr.includes(':')) {
        setErrMsg('自定义目标须为 host:port 格式（例如 1.1.1.1:443）')
        return
      }
      setErrMsg('')
      try {
        if (existing) {
          await updateMut.mutateAsync({
            id: existing.id,
            req: { name: name.trim(), kind: 'custom', node_id: 0, addr: cleanAddr, enabled },
          })
          toast.success('探测目标已更新')
        } else {
          await createMut.mutateAsync({
            name: name.trim(),
            kind: 'custom',
            addr: cleanAddr,
            enabled,
          })
          toast.success('探测目标已创建并下发')
        }
        onOpenChange(false)
      } catch (err) {
        setErrMsg(err instanceof ApiError ? err.message : '保存探测目标失败')
      }
    }
  }

  const isOnlyNodeSelected =
    kind === 'node' && nodes.length === 1 && Number(nodeId) === nodes[0].id

  const isPending = createMut.isPending || updateMut.isPending

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty}
      closeable={!isPending}
      title={existing ? `编辑探测目标 · ${existing.name}` : '添加探测目标'}
      footer={({ requestClose }) => (
        <>
          <Button type="button" variant="outline" onClick={requestClose} disabled={isPending}>
            取消
          </Button>
          <Button variant="default" type="submit" form="probe-target-form" disabled={isPending}>
            {isPending ? '保存中…' : '保存'}
          </Button>
        </>
      )}
    >
      <form id="probe-target-form" onSubmit={handleSubmit} className="flex flex-col gap-3.5" noValidate>
        <div className="flex flex-col gap-1.5">
          <Label>目标类型</Label>
          <SegmentedControl
            value={kind}
            onChange={(v) => {
              setKind(v as ProbeKind)
              setErrMsg('')
            }}
            className="w-full"
            items={[
              { value: 'node', label: '节点目标（自动取节点地址）' },
              { value: 'custom', label: '自定义 host:port' },
            ]}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="pt-name">显示名称</Label>
          <Input
            id="pt-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={kind === 'node' ? '例如：东京-1' : '例如：Cloudflare DNS'}
          />
        </div>

        {kind === 'node' ? (
          <>
            <div className="flex flex-col gap-1.5">
              <Label>目标节点</Label>
              <Select
                value={nodeId}
                onChange={(val) => {
                  setNodeId(val)
                  setPort('')
                  const nd = nodes.find((x) => x.id === Number(val))
                  if (nd && !existing) setName(nd.name)
                }}
                options={nodeOptions}
                className="w-full"
                menuClassName="w-full"
                ariaLabel="选择目标节点"
              />
            </div>

            {isOnlyNodeSelected && (
              <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2 text-[12px] text-warning">
                <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                <span>
                  只有一台节点时，节点目标不会被探测（节点不探测自己），建议添加自定义目标。
                </span>
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <Label>探测 TCP 端口</Label>
              {tcpPortOptions.length > 0 ? (
                <Select
                  value={port}
                  onChange={setPort}
                  options={tcpPortOptions}
                  placeholder="从该节点的入站或转发端口中选择"
                  className="w-full"
                  menuClassName="w-full"
                  ariaLabel="选择探测 TCP 端口"
                />
              ) : (
                <Input
                  type="number"
                  min={1}
                  max={65535}
                  className="tabular-mono"
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  placeholder="该节点暂无入站/转发 TCP 端口，可手动输入端口号"
                />
              )}
              <p className="m-0 text-[11px] text-muted-foreground">
                节点探测自身目标时会自动跳过。
              </p>
            </div>
          </>
        ) : (
          <div className="flex flex-col gap-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="pt-addr">目标地址（host:port）</Label>
              <Input
                id="pt-addr"
                className="tabular-mono"
                value={addr}
                onChange={(e) => setAddr(e.target.value)}
                placeholder="例如：1.1.1.1:443 或 www.google.com:443"
              />
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-muted-foreground">快捷填充：</span>
              {COMMON_PROBE_PRESETS.map((preset) => (
                <Button
                  key={preset.addr}
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => {
                    setName(preset.name)
                    setAddr(preset.addr)
                    setErrMsg('')
                  }}
                >
                  {preset.label}
                </Button>
              ))}
            </div>
          </div>
        )}

        <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted px-3 py-2.5">
          <div>
            <div className="text-[13px] font-semibold">启用探测</div>
            <div className="text-[12px] text-muted-foreground">启用后下发至所有在线节点周期测速</div>
          </div>
          <Switch checked={enabled} onChange={setEnabled} ariaLabel="启用探测" />
        </div>

        {errMsg && <p className="m-0 text-[12px] text-destructive">{errMsg}</p>}
      </form>
    </Dialog>
  )
}
