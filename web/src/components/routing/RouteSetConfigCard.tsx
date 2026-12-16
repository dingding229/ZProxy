import {
  AlertTriangle,
  Ban,
  Loader2,
  Save,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react'
import type { RouteSetItem, RouteTemplateName, SniffingSpec } from '@/api/routing'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'

export function RouteSetConfigCard({
  activeSet,
  dirty,
  boundNodesCount,
  draftName,
  draftDefaultOut,
  draftDomainStrategy,
  draftSniffing,
  outboundOptions,
  warningsByRule,
  hasOutbounds,
  saving,
  applyingTemplate,
  onNameChange,
  onDefaultOutChange,
  onDomainStrategyChange,
  onSniffingChange,
  onSave,
  onDelete,
  onApplyTemplate,
  onOpenStreamTemplate,
}: {
  activeSet: RouteSetItem
  dirty: boolean
  boundNodesCount: number
  draftName: string
  draftDefaultOut: string
  draftDomainStrategy: string
  draftSniffing: SniffingSpec
  outboundOptions: SelectOption[]
  warningsByRule: Map<number, string[]>
  hasOutbounds: boolean
  saving: boolean
  applyingTemplate: boolean
  onNameChange: (v: string) => void
  onDefaultOutChange: (v: string) => void
  onDomainStrategyChange: (v: string) => void
  onSniffingChange: (v: SniffingSpec) => void
  onSave: () => void
  onDelete: () => void
  onApplyTemplate: (tpl: RouteTemplateName) => void
  onOpenStreamTemplate: () => void
}) {
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>{activeSet.name}</span>
            {dirty ? <Badge variant="warning">有未保存修改</Badge> : null}
            <Badge variant="default">{boundNodesCount} 台绑定服务器</Badge>
          </CardTitle>
          <CardDescription>
            规则按从上到下顺序匹配；编辑暂存在本地，点击「保存并热下发」统一同步至所有绑定服务器
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="destructive-outline" size="sm" onClick={onDelete}>
            <Trash2 />
            删除方案
          </Button>
          <Button variant="default" size="sm" disabled={!dirty || saving} onClick={onSave}>
            {saving ? <Loader2 className="animate-spin" /> : <Save />}
            保存并热下发
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rs-name">方案名称</Label>
            <Input
              id="rs-name"
              value={draftName}
              onChange={(e) => onNameChange(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label>默认出站（未命中规则时）</Label>
            <Select
              value={draftDefaultOut}
              onChange={onDefaultOutChange}
              options={outboundOptions}
            />
            {warningsByRule.has(0) && (
              <div className="flex items-center gap-1 text-[11.5px] text-warning">
                <AlertTriangle className="size-3 shrink-0" />
                在 {warningsByRule.get(0)!.join('、')} 上不可用，已跳过
              </div>
            )}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label>域名匹配策略</Label>
            <Select
              value={draftDomainStrategy}
              onChange={onDomainStrategyChange}
              options={[
                { value: 'AsIs', label: 'AsIs（仅按域名匹配）' },
                { value: 'IPIfNonMatch', label: 'IPIfNonMatch（未命中域名时解析 IP）' },
                { value: 'IPOnDemand', label: 'IPOnDemand（按需解析 IP）' },
              ]}
            />
          </div>
        </div>

        {/* Sniffing Settings */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/30 px-3.5 py-2.5 text-[12.5px]">
          <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
            <input
              type="checkbox"
              checked={draftSniffing.enabled}
              onChange={(e) =>
                onSniffingChange({ ...draftSniffing, enabled: e.target.checked })
              }
              className="size-4 accent-primary"
            />
            <span>启用流量嗅探（Sniffing）</span>
          </label>
          {draftSniffing.enabled && (
            <div className="flex flex-wrap items-center gap-4 text-muted-foreground">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(draftSniffing.override)}
                  onChange={(e) =>
                    onSniffingChange({ ...draftSniffing, override: e.target.checked })
                  }
                  className="size-3.5 accent-primary"
                />
                <span>用嗅探域名覆盖实际拨号目标（override）</span>
              </label>
              <label className="inline-flex items-center gap-1.5">
                <span>首包超时 (ms)</span>
                <Input
                  type="number"
                  min={50}
                  max={5000}
                  className="tabular-mono h-7 w-[84px] px-2 text-[12px]"
                  value={draftSniffing.timeout_ms ?? 300}
                  onChange={(e) => {
                    const v = Number(e.target.value)
                    onSniffingChange({
                      ...draftSniffing,
                      timeout_ms: Number.isFinite(v) && v > 0 ? v : 300,
                    })
                  }}
                />
              </label>
            </div>
          )}
        </div>

        {/* Quick Templates */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[12px] font-medium text-muted-foreground">快速套用模板：</span>
          <Button
            variant="outline"
            size="xs"
            disabled={applyingTemplate}
            onClick={() => onApplyTemplate('block_private')}
          >
            <ShieldAlert className="size-3.5 text-warning" />
            屏蔽私有地址
          </Button>
          <Button
            variant="outline"
            size="xs"
            disabled={applyingTemplate}
            onClick={() => onApplyTemplate('block_bt')}
          >
            <Ban className="size-3.5 text-destructive" />
            屏蔽 BitTorrent
          </Button>
          <Button
            variant="outline"
            size="xs"
            disabled={applyingTemplate}
            onClick={() => onApplyTemplate('block_cn')}
          >
            <Ban className="size-3.5 text-muted-foreground" />
            屏蔽回国流量
          </Button>
          <Button
            variant="outline"
            size="xs"
            disabled={applyingTemplate || !hasOutbounds}
            title={!hasOutbounds ? '请先在出站管理中创建一个出口' : undefined}
            onClick={onOpenStreamTemplate}
          >
            <Sparkles className="size-3.5 text-primary-ink" />
            流媒体 / AI 解锁
          </Button>
        </div>
      </CardContent>
    </Card>
  )
}
