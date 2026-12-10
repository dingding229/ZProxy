import { useState, type Dispatch, type SetStateAction } from 'react'
import { AlertTriangle, ArrowDown, ArrowUp, GripVertical, Plus, Trash2 } from 'lucide-react'
import type { ForwardBalance, ForwardNetwork } from '@/api/types'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SegmentedControl } from '@/components/ui/tabs'
import { cn } from '@/lib/utils'
import { ForwardToggleRow } from './ForwardRelayFormFields'

export interface TargetDraft {
  id: string
  addr: string
  weight: string
}

const BALANCE_OPTIONS = [
  { value: 'roundrobin', label: '轮询（加权平滑 roundrobin）' },
  { value: 'iphash', label: '按来源 IP（iphash）' },
  { value: 'failover', label: '故障转移（failover）' },
]

export function ForwardGenericFormFields({
  isEdit,
  nodeId,
  onNodeIdChange,
  nodeOptions,
  name,
  onNameChange,
  listen,
  onListenChange,
  port,
  onPortChange,
  network,
  onNetworkChange,
  balance,
  onBalanceChange,
  isFailover,
  targets,
  setTargets,
  healthCheck,
  onHealthCheckChange,
  connLog,
  onConnLogChange,
  udpIdleSec,
  onUdpIdleSecChange,
  remark,
  onRemarkChange,
  errors,
}: {
  isEdit: boolean
  nodeId: string
  onNodeIdChange: (v: string) => void
  nodeOptions: Array<{ value: string; label: string }>
  name: string
  onNameChange: (v: string) => void
  listen: string
  onListenChange: (v: string) => void
  port: string
  onPortChange: (v: string) => void
  network: ForwardNetwork
  onNetworkChange: (v: ForwardNetwork) => void
  balance: ForwardBalance
  onBalanceChange: (v: string) => void
  isFailover: boolean
  targets: TargetDraft[]
  setTargets: Dispatch<SetStateAction<TargetDraft[]>>
  healthCheck: boolean
  onHealthCheckChange: (v: boolean) => void
  connLog: boolean
  onConnLogChange: (v: boolean) => void
  udpIdleSec: string
  onUdpIdleSecChange: (v: string) => void
  remark: string
  onRemarkChange: (v: string) => void
  errors: Record<string, string>
}) {
  const [dragIdx, setDragIdx] = useState<number | null>(null)
  const [overIdx, setOverIdx] = useState<number | null>(null)

  const moveTarget = (from: number, to: number) => {
    if (to < 0 || to >= targets.length || from === to) return
    setTargets((prev) => {
      const next = [...prev]
      const [moved] = next.splice(from, 1)
      next.splice(to, 0, moved)
      return next
    })
  }

  return (
    <>
      <div className="flex flex-col gap-1.5">
        <Label>所属节点</Label>
        <Select
          value={nodeId}
          onChange={onNodeIdChange}
          options={nodeOptions}
          disabled={isEdit}
          className="w-full"
          menuClassName="w-full"
          ariaLabel="所属节点"
        />
        {errors.node_id && <p className="text-[12px] text-destructive">{errors.node_id}</p>}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ff-name">规则名称</Label>
        <Input
          id="ff-name"
          value={name}
          onChange={(e) => onNameChange(e.target.value)}
          placeholder="例如：东京 · 媒体回源集群"
        />
        {errors.name && <p className="text-[12px] text-destructive">{errors.name}</p>}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ff-listen">监听 IP</Label>
        <Input
          id="ff-listen"
          className="tabular-mono"
          value={listen}
          onChange={(e) => onListenChange(e.target.value)}
          placeholder="::"
        />
        <p className="text-[11px] text-muted-foreground">默认 :: 监听全部 IPv4/IPv6 地址</p>
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ff-port">监听端口</Label>
        <Input
          id="ff-port"
          type="number"
          min={1}
          max={65535}
          className="tabular-mono"
          value={port}
          onChange={(e) => onPortChange(e.target.value)}
        />
        {errors.port ? (
          <p className="text-[12px] text-destructive">{errors.port}</p>
        ) : (
          <p className="text-[11px] text-muted-foreground">范围 1–65535；TCP 与 UDP 可同端口共存</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label>转发协议</Label>
        <SegmentedControl
          value={network}
          onChange={(v) => onNetworkChange(v as ForwardNetwork)}
          className="w-full"
          items={[
            { value: 'tcp', label: 'TCP' },
            { value: 'udp', label: 'UDP' },
            { value: 'tcp+udp', label: 'TCP+UDP' },
          ]}
        />
      </div>

      <div className="flex flex-col gap-1.5">
        <Label>负载均衡策略</Label>
        <Select
          value={balance}
          onChange={onBalanceChange}
          options={BALANCE_OPTIONS}
          className="w-full"
          menuClassName="w-full"
          ariaLabel="负载均衡策略"
        />
      </div>

      {isFailover && (
        <div className="sm:col-span-2 flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2 text-[12px] leading-relaxed text-primary-ink">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            故障转移模式已自动开启健康检查：<strong>按顺序使用第一个健康目标</strong>
            （至少需配置 2 个目标；权重不生效，主目标恢复健康后新连接自动切回）。
          </span>
        </div>
      )}

      <div className="sm:col-span-2 flex flex-col gap-2">
        <div className="flex items-center justify-between gap-2">
          <Label>转发目标（{targets.length} / 16，可拖拽调整顺序）</Label>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={targets.length >= 16}
            onClick={() =>
              setTargets((prev) => [
                ...prev,
                { id: `t-${Date.now()}-${prev.length}`, addr: '', weight: '1' },
              ])
            }
          >
            <Plus className="size-3.5" />
            添加目标
          </Button>
        </div>

        <div className="flex flex-col gap-2">
          {targets.map((t, idx) => (
            <div
              key={t.id}
              draggable
              onDragStart={() => setDragIdx(idx)}
              onDragEnd={() => {
                setDragIdx(null)
                setOverIdx(null)
              }}
              onDragOver={(e) => {
                e.preventDefault()
                setOverIdx(idx)
              }}
              onDragLeave={() => setOverIdx((cur) => (cur === idx ? null : cur))}
              onDrop={(e) => {
                e.preventDefault()
                if (dragIdx !== null && dragIdx !== idx) {
                  moveTarget(dragIdx, idx)
                }
                setDragIdx(null)
                setOverIdx(null)
              }}
              className={cn(
                'flex flex-col gap-2 rounded-[8px] border border-border bg-muted p-2 transition-colors sm:flex-row sm:items-center',
                dragIdx === idx && 'border-dashed border-primary opacity-50',
                overIdx === idx && dragIdx !== idx && 'border-primary ring-2 ring-primary-soft',
              )}
            >
              <div className="flex min-w-0 flex-1 items-center gap-1.5">
                <span
                  className="inline-flex size-6 shrink-0 cursor-grab items-center justify-center text-muted-foreground active:cursor-grabbing"
                  title="拖动排序"
                >
                  <GripVertical className="size-3.5" />
                </span>
                <Input
                  className="tabular-mono min-w-0 flex-1"
                  placeholder="host:port（例如 origin-a.internal:443）"
                  value={t.addr}
                  onChange={(e) => {
                    const v = e.target.value
                    setTargets((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, addr: v } : item)),
                    )
                  }}
                />
              </div>

              <div className="flex shrink-0 items-center justify-between gap-2 sm:justify-end">
                {isFailover ? (
                  <span className="tabular-mono text-[11px] text-muted-foreground">
                    优先级 #{idx + 1}
                  </span>
                ) : (
                  <div className="inline-flex items-center gap-1.5">
                    <span className="text-[12px] text-muted-foreground sm:hidden">权重</span>
                    <Input
                      type="number"
                      min={0}
                      max={100}
                      title="权重 (0–100)"
                      placeholder="权重"
                      className="tabular-mono w-[68px] text-center"
                      value={t.weight}
                      onChange={(e) => {
                        const v = e.target.value
                        setTargets((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, weight: v } : item)),
                        )
                      }}
                    />
                  </div>
                )}

                <div className="inline-flex items-center gap-1">
                  <Button
                    type="button"
                    variant="outline"
                    size="icon-sm"
                    disabled={idx === 0}
                    title="上移"
                    aria-label="上移"
                    onClick={() => moveTarget(idx, idx - 1)}
                  >
                    <ArrowUp className="size-3.5" />
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="icon-sm"
                    disabled={idx === targets.length - 1}
                    title="下移"
                    aria-label="下移"
                    onClick={() => moveTarget(idx, idx + 1)}
                  >
                    <ArrowDown className="size-3.5" />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    disabled={targets.length <= 1}
                    title="删除目标"
                    aria-label="删除目标"
                    className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                    onClick={() =>
                      setTargets((prev) =>
                        prev.length > 1 ? prev.filter((_, i) => i !== idx) : prev,
                      )
                    }
                  >
                    <Trash2 className="size-3.5" />
                  </Button>
                </div>
              </div>
            </div>
          ))}
        </div>

        {errors.targets ? (
          <p className="text-[12px] text-destructive">{errors.targets}</p>
        ) : (
          <p className="text-[11px] text-muted-foreground">
            {isFailover
              ? '每行格式为 host:port，故障转移按自上而下顺序切换，无需设置权重。'
              : '每行格式为 host:port（支持域名，Agent 带 TTL 缓存解析）；右侧数字为权重（0–100，0 视为 1）。'}
          </p>
        )}
      </div>

      <div className="sm:col-span-2 flex flex-col gap-2.5">
        <ForwardToggleRow
          title="启用健康检查"
          description="每 10 秒探测目标连通性（纯 UDP 仅做 DNS 检查），连续 2 次失败摘除"
          checked={isFailover ? true : healthCheck}
          disabled={isFailover}
          disabledTitle="故障转移模式必须开启健康检查"
          onChange={onHealthCheckChange}
        />
        <ForwardToggleRow
          title="记录连接日志"
          description="开启后记录每条新 TCP 连接与 UDP 会话的来源 IP 及选中目标"
          checked={connLog}
          onChange={onConnLogChange}
        />
      </div>

      <div className="sm:col-span-2">
        <details
          open={udpIdleSec.trim() !== ''}
          className="rounded-[8px] border border-border bg-muted px-3 py-2.5"
        >
          <summary className="flex cursor-pointer list-none items-center justify-between text-[13px] font-semibold text-foreground-secondary">
            <span>高级设置（UDP 空闲超时）</span>
            <span className="tabular-mono text-[12px] font-normal text-muted-foreground">
              {udpIdleSec.trim() ? `当前 ${udpIdleSec.trim()}s` : '默认 60s'} ▾
            </span>
          </summary>
          <div className="mt-2.5 border-t border-border pt-2.5 flex flex-col gap-1.5">
            <Label htmlFor="ff-udp-idle">UDP 会话空闲超时（秒）</Label>
            <Input
              id="ff-udp-idle"
              type="number"
              min={0}
              max={3600}
              placeholder="默认 60 秒"
              className="tabular-mono"
              value={udpIdleSec}
              onChange={(e) => onUdpIdleSecChange(e.target.value)}
            />
            {errors.udp_idle_sec ? (
              <p className="text-[12px] text-destructive">{errors.udp_idle_sec}</p>
            ) : (
              <p className="text-[11px] text-muted-foreground">
                留空使用默认 60 秒；自定义范围 10–3600 秒
              </p>
            )}
          </div>
        </details>
      </div>

      <div className="sm:col-span-2 flex flex-col gap-1.5">
        <Label htmlFor="ff-remark">备注（可选）</Label>
        <Input
          id="ff-remark"
          value={remark}
          onChange={(e) => onRemarkChange(e.target.value)}
          placeholder="用途说明或上下游信息…"
        />
      </div>
    </>
  )
}
