import { useEffect, useMemo, useState } from 'react'
import { Check, ChevronDown, ChevronRight, Copy, Terminal } from 'lucide-react'
import { toast } from 'sonner'
import {
  type ExtEntry,
  useCreateForwardExtEntry,
  useCreateInboundExtEntry,
  useUpdateExtEntry,
} from '@/api/extEntries'
import { ApiError } from '@/api/http'
import {
  buildNftablesForwardScript,
  formatExtEntryPath,
  formatPortDisplay,
} from '@/lib/extEntries'
import { copyText } from '@/lib/clipboard'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'

export interface ExtEntryTargetContext {
  kind: 'inbound' | 'forward'
  id: number
  targetNodeName: string
  targetNodeAddress: string
  targetNodeRelayAddress?: string
  targetNodeReportedIPv4?: string
  targetNodeReportedIPv6?: string
  targetListenPort: number
  targetPublicPort?: number
  targetNetwork: string
  portSpan: number
  landingNodeName?: string
  landingInboundPort?: number
  landingInboundPortEnd?: number
  chain?: Array<{ node_name?: string; port?: number; port_end?: number }>
}

export function ExtEntryFormDialog({
  open,
  onOpenChange,
  target,
  editing,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  target: ExtEntryTargetContext
  editing?: ExtEntry | null
}) {
  const isEdit = Boolean(editing)
  const createInbMut = useCreateInboundExtEntry(target.kind === 'inbound' ? target.id : 0)
  const createFwdMut = useCreateForwardExtEntry(target.kind === 'forward' ? target.id : 0)
  const updateMut = useUpdateExtEntry()

  const [name, setName] = useState('')
  const [host, setHost] = useState('')
  const [portStr, setPortStr] = useState('')
  const [sourceIPs, setSourceIPs] = useState('')
  const [sourceIPsOpen, setSourceIPsOpen] = useState(false)
  const [remark, setRemark] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [copiedCmd, setCopiedCmd] = useState(false)
  const [errorMsg, setErrorMsg] = useState('')

  useEffect(() => {
    if (!open) return
    setErrorMsg('')
    setCopiedCmd(false)
    if (editing) {
      setName(editing.name)
      setHost(editing.host)
      setPortStr(String(editing.port))
      setSourceIPs(editing.source_ips || '')
      setSourceIPsOpen(Boolean(editing.source_ips))
      setRemark(editing.remark || '')
      setEnabled(editing.enabled)
      setCmdOpen(false)
    } else {
      setName('')
      setHost('')
      setPortStr('')
      setSourceIPs('')
      setSourceIPsOpen(false)
      setRemark('')
      setEnabled(true)
      setCmdOpen(false)
    }
  }, [open, editing])

  const span = Math.max(1, editing?.port_span ?? target.portSpan ?? 1)
  const parsedPort = Number.parseInt(portStr.trim(), 10)
  const validPort = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
  const portRangeEnd = validPort && span > 1 ? parsedPort + span - 1 : 0
  const portRangeOverflow = validPort && span > 1 && portRangeEnd > 65535

  const previewPath = useMemo(() => {
    const extHost = host.trim() || '203.0.113.5'
    const extPort = validPort ? parsedPort : 30001
    if (editing) {
      return formatExtEntryPath({
        ...editing,
        host: extHost,
        port: extPort,
      })
    }
    return formatExtEntryPath({
      host: extHost,
      port: extPort,
      port_span: span,
      forward_id: target.kind === 'forward' ? target.id : null,
      target_node_name: target.targetNodeName,
      target_listen_port: target.targetListenPort,
      landing_node_name: target.landingNodeName ?? target.targetNodeName,
      landing_inbound_port: target.landingInboundPort ?? target.targetListenPort,
      landing_inbound_port_end: target.landingInboundPortEnd,
      chain: target.chain,
    })
  }, [editing, host, validPort, parsedPort, span, target])

  const nftInfo = useMemo(() => {
    const extPort = validPort ? parsedPort : 30001
    return buildNftablesForwardScript({
      extPort,
      previousExtPort: editing?.port,
      targetAddress: editing?.target_node_address ?? target.targetNodeAddress,
      targetRelayAddress: editing?.target_node_relay_address ?? target.targetNodeRelayAddress,
      targetReportedIPv4: editing?.target_node_reported_ipv4 ?? target.targetNodeReportedIPv4,
      targetReportedIPv6: editing?.target_node_reported_ipv6 ?? target.targetNodeReportedIPv6,
      targetListenPort: editing?.target_listen_port ?? target.targetListenPort,
      targetPublicPort: editing?.target_public_port ?? target.targetPublicPort,
      network: editing?.target_network ?? target.targetNetwork,
      portSpan: span,
      isForwardTarget: editing ? Boolean(editing.forward_id) : target.kind === 'forward',
    })
  }, [editing, target, validPort, parsedPort, span])

  const isPending = createInbMut.isPending || createFwdMut.isPending || updateMut.isPending

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setErrorMsg('')
    const trimmedName = name.trim()
    const trimmedHost = host.trim()
    if (!trimmedName) {
      setErrorMsg('请填写外部入口名称')
      return
    }
    if (!trimmedHost) {
      setErrorMsg('请填写外部服务器地址（域名、IPv4 或 IPv6）')
      return
    }
    if (!validPort) {
      setErrorMsg('外部端口必须在 1-65535 之间')
      return
    }
    if (portRangeOverflow) {
      setErrorMsg(`端口段 ${parsedPort}-${portRangeEnd} 超出 65535 上限（需要连续 ${span} 个端口）`)
      return
    }
    const payload = {
      name: trimmedName,
      host: trimmedHost,
      port: parsedPort,
      source_ips: sourceIPs.trim(),
      enabled,
      remark: remark.trim(),
    }
    try {
      if (editing) {
        await updateMut.mutateAsync({ id: editing.id, input: payload })
        toast.success('外部入口已更新')
      } else if (target.kind === 'inbound') {
        await createInbMut.mutateAsync(payload)
        toast.success('外部入口已添加')
      } else {
        await createFwdMut.mutateAsync(payload)
        toast.success('外部入口已添加')
      }
      onOpenChange(false)
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '保存失败'
      setErrorMsg(msg)
    }
  }

  async function handleCopyCmd() {
    const ok = await copyText(nftInfo.script)
    if (ok) {
      setCopiedCmd(true)
      toast.success('已复制 nftables 转发命令')
      setTimeout(() => setCopiedCmd(false), 1800)
    } else {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={isEdit ? '编辑外部入口' : '添加外部入口'}
      description="为没有安装 Agent 的外部服务器（如 nftables 端口转发）生成额外的订阅节点，不影响原有直连与中转。"
      wide
      footer={
        <>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button type="submit" form="ext-entry-form" variant="default" disabled={isPending}>
            {isPending ? '保存中…' : isEdit ? '保存修改' : '添加外部入口'}
          </Button>
        </>
      }
    >
      <form id="ext-entry-form" onSubmit={(e) => void handleSubmit(e)}>
        <div className="flex flex-col gap-4">
            <div className="rounded-lg border border-border bg-muted/50 px-3 py-2 text-[12px] text-foreground-secondary">
              <div className="font-medium text-foreground">访问路径预览</div>
              <div className="mt-0.5 break-all tabular-mono">{previewPath}</div>
            </div>

            {errorMsg && (
              <div
                role="alert"
                className="rounded-lg border border-destructive-border bg-destructive-soft px-3 py-2 text-[13px] text-destructive"
              >
                {errorMsg}
              </div>
            )}

            <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="ext-entry-name">入口名称</Label>
                <Input
                  id="ext-entry-name"
                  placeholder="例如：Demo 外部入口"
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value)
                    if (errorMsg) setErrorMsg('')
                  }}
                  maxLength={64}
                  required
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ext-entry-host">外部地址（域名或 IP）</Label>
                <Input
                  id="ext-entry-host"
                  placeholder="203.0.113.5 或 edge.example.com"
                  value={host}
                  onChange={(e) => {
                    setHost(e.target.value)
                    if (errorMsg) setErrorMsg('')
                  }}
                  required
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ext-entry-port">
                  {span > 1 ? '外部起始端口' : '外部端口'}
                </Label>
                <Input
                  id="ext-entry-port"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder={span > 1 ? '例如：31000' : '例如：30001'}
                  value={portStr}
                  onChange={(e) => {
                    setPortStr(e.target.value)
                    if (errorMsg) setErrorMsg('')
                  }}
                  required
                />
                {span > 1 && (
                  <p
                    className={`text-[12px] ${portRangeOverflow ? 'text-destructive' : 'text-muted-foreground'}`}
                  >
                    {validPort
                      ? `对应外部端口段：${formatPortDisplay(parsedPort, span)}（共 ${span} 个连续端口）`
                      : `当前目标为端口段，需连续 ${span} 个端口`}
                  </p>
                )}
              </div>
            </div>

            <div className="rounded-lg border border-border bg-card">
              <button
                type="button"
                className="flex w-full items-center justify-between px-3 py-2 text-left text-[13px] font-medium text-foreground hover:bg-muted/40"
                onClick={() => setSourceIPsOpen((v) => !v)}
              >
                <span>转发源 IP（可选，用于排除在线 IP 限制与防误封）</span>
                {sourceIPsOpen ? (
                  <ChevronDown className="size-4 text-muted-foreground" />
                ) : (
                  <ChevronRight className="size-4 text-muted-foreground" />
                )}
              </button>
              {sourceIPsOpen && (
                <div className="flex flex-col gap-1.5 border-t border-border px-3 py-2.5">
                  <Label htmlFor="ext-entry-source-ips" className="text-[12px] text-muted-foreground">
                    外部地址为 IP 时已自动计入；仅当外部服务器做源地址伪装后的出口 IP 与外部地址不同（或外部地址为域名、有多出口 IP）时填写，多个用逗号或换行分隔。
                  </Label>
                  <Input
                    id="ext-entry-source-ips"
                    placeholder="例如：203.0.113.6, 2001:db8::5"
                    value={sourceIPs}
                    onChange={(e) => setSourceIPs(e.target.value)}
                  />
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ext-entry-remark">备注（可选）</Label>
                <Input
                  id="ext-entry-remark"
                  placeholder="用途或机房说明"
                  value={remark}
                  onChange={(e) => setRemark(e.target.value)}
                  maxLength={256}
                />
              </div>

              <div className="flex items-center justify-between rounded-lg border border-border px-3 py-2 sm:mt-5">
                <Label htmlFor="ext-entry-enabled" className="cursor-pointer text-[13px]">
                  启用该外部入口
                </Label>
                <Switch
                  id="ext-entry-enabled"
                  checked={enabled}
                  onChange={setEnabled}
                />
              </div>
            </div>

            <div className="rounded-lg border border-border bg-card">
              <button
                type="button"
                className="flex w-full items-center justify-between px-3 py-2 text-left text-[13px] font-medium text-foreground hover:bg-muted/40"
                onClick={() => setCmdOpen((v) => !v)}
              >
                <span className="inline-flex items-center gap-1.5">
                  <Terminal className="size-4 text-muted-foreground" />
                  转发命令（nftables 示例）
                </span>
                {cmdOpen ? (
                  <ChevronDown className="size-4 text-muted-foreground" />
                ) : (
                  <ChevronRight className="size-4 text-muted-foreground" />
                )}
              </button>
              {cmdOpen && (
                <div className="flex flex-col gap-2 border-t border-border px-3 py-2.5">
                  {nftInfo.addressHint && (
                    <p
                      className={`text-[12px] ${nftInfo.addressUncertain ? 'text-warning' : 'text-muted-foreground'}`}
                    >
                      {nftInfo.addressHint}
                    </p>
                  )}
                  {nftInfo.publicPortNote && (
                    <p className="text-[12px] text-muted-foreground">{nftInfo.publicPortNote}</p>
                  )}
                  <pre className="max-h-48 overflow-auto rounded-md border border-border bg-muted/60 p-2.5 text-[11px] leading-relaxed tabular-mono text-foreground">
                    {nftInfo.script}
                  </pre>
                  <div className="flex justify-end">
                    <Button type="button" variant="outline" size="sm" onClick={() => void handleCopyCmd()}>
                      {copiedCmd ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                      {copiedCmd ? '已复制' : '复制转发命令'}
                    </Button>
                  </div>
                </div>
              )}
            </div>
        </div>
      </form>
    </Dialog>
  )
}
