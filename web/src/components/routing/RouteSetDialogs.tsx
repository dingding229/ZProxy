import type { FormEvent } from 'react'
import { Loader2 } from 'lucide-react'
import type { OutboundItem, RouteSetItem, RouteTemplateName } from '@/api/routing'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { formatOutboundEgressSummary } from './outboundFormConfig'

export type DiscardAction =
  | { kind: 'select'; id: number }
  | { kind: 'template'; tpl: RouteTemplateName; outboundId?: number }
  | null

export function RouteSetDialogs({
  createOpen,
  onCreateOpenChange,
  newName,
  onNewNameChange,
  creating,
  onCreateSubmit,
  streamTplOpen,
  onStreamTplOpenChange,
  streamOutboundId,
  onStreamOutboundIdChange,
  outbounds,
  applyingTemplate,
  onApplyStreamTemplate,
  discardAction,
  onDiscardClose,
  onDiscardConfirm,
  deleteTarget,
  onDeleteClose,
  deleting,
  onDeleteConfirm,
  inUseNodeIDs,
  onInUseClose,
  nodeNameMap,
}: {
  createOpen: boolean
  onCreateOpenChange: (open: boolean) => void
  newName: string
  onNewNameChange: (v: string) => void
  creating: boolean
  onCreateSubmit: (e: FormEvent) => void
  streamTplOpen: boolean
  onStreamTplOpenChange: (open: boolean) => void
  streamOutboundId: string
  onStreamOutboundIdChange: (v: string) => void
  outbounds: OutboundItem[]
  applyingTemplate: boolean
  onApplyStreamTemplate: () => void
  discardAction: DiscardAction
  onDiscardClose: () => void
  onDiscardConfirm: () => void
  deleteTarget: RouteSetItem | null
  onDeleteClose: () => void
  deleting: boolean
  onDeleteConfirm: () => void
  inUseNodeIDs: number[] | null
  onInUseClose: () => void
  nodeNameMap: Map<number, string>
}) {
  return (
    <>
      {/* Create Route Set Dialog */}
      <Dialog
        open={createOpen}
        onOpenChange={onCreateOpenChange}
        dirty={Boolean(newName.trim())}
        closeable={!creating}
        title="新建路由方案"
        description="创建后可在方案内编排分流规则，并绑定到一台或多台服务器"
        footer={({ requestClose }) => (
          <>
            <Button variant="outline" onClick={requestClose} disabled={creating}>
              取消
            </Button>
            <Button
              variant="default"
              type="submit"
              form="create-rs-form"
              disabled={!newName.trim() || creating}
            >
              {creating ? <Loader2 className="animate-spin" /> : null}
              创建
            </Button>
          </>
        )}
      >
        <form id="create-rs-form" onSubmit={onCreateSubmit} className="flex flex-col gap-2">
          <Label htmlFor="new-rs-name">方案名称</Label>
          <Input
            id="new-rs-name"
            value={newName}
            onChange={(e) => onNewNameChange(e.target.value)}
            placeholder="例如：默认流媒体解锁方案"
            autoFocus
          />
        </form>
      </Dialog>

      {/* Streaming/AI Template Dialog */}
      <Dialog
        open={streamTplOpen}
        onOpenChange={onStreamTplOpenChange}
        dirty={Boolean(streamOutboundId)}
        closeable={!applyingTemplate}
        title="套用模板：流媒体与 AI 解锁"
        description="将追加一条 geosite:netflix, disney, openai, anthropic, google-gemini 规则并指向所选出站"
        footer={({ requestClose }) => (
          <>
            <Button variant="outline" onClick={requestClose} disabled={applyingTemplate}>
              取消
            </Button>
            <Button
              variant="default"
              disabled={!streamOutboundId || applyingTemplate}
              onClick={onApplyStreamTemplate}
            >
              {applyingTemplate ? <Loader2 className="animate-spin" /> : null}
              追加规则
            </Button>
          </>
        )}
      >
        <div className="flex flex-col gap-2">
          <Label>选择解锁出站</Label>
          <Select
            value={streamOutboundId}
            onChange={onStreamOutboundIdChange}
            options={outbounds.map((o) => {
              const egress = formatOutboundEgressSummary(o)
              return {
                value: String(o.id),
                label: egress ? `${o.name} (${o.tag} · ${egress})` : `${o.name} (${o.tag})`,
                badge: o.node_id ? '单服务器' : '全局',
              }
            })}
            placeholder="选择出站"
          />
        </div>
      </Dialog>

      {/* Unsaved Changes Confirm */}
      <ConfirmDialog
        open={Boolean(discardAction)}
        onOpenChange={(o) => {
          if (!o) onDiscardClose()
        }}
        title={discardAction?.kind === 'template' ? '确认套用预设模板' : '放弃未保存的修改'}
        description={
          discardAction?.kind === 'template'
            ? '套用预设模板会直接追加规则到服务端，请先保存当前未保存修改，或确认继续？'
            : '当前路由方案有未保存的修改，切换将放弃这些修改，是否继续？'
        }
        confirmLabel="继续"
        destructive={discardAction?.kind === 'select'}
        loading={applyingTemplate}
        onConfirm={onDiscardConfirm}
      />

      {/* Delete Confirm */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(o) => {
          if (!o) onDeleteClose()
        }}
        title="删除路由方案"
        description={`确定删除路由方案「${deleteTarget?.name ?? ''}」及其全部规则吗？此操作不可撤销。`}
        confirmLabel="确认删除"
        loading={deleting}
        onConfirm={onDeleteConfirm}
      />

      {/* 409 route_set_in_use Dialog */}
      <Dialog
        open={Boolean(inUseNodeIDs)}
        onOpenChange={(o) => {
          if (!o) onInUseClose()
        }}
        title="无法删除路由方案：正被服务器使用"
        description="请先在对应服务器详情页解除路由方案绑定，然后再删除该方案。"
        footer={
          <Button variant="default" onClick={onInUseClose}>
            知道了
          </Button>
        }
      >
        <div className="flex flex-wrap gap-2">
          {(inUseNodeIDs ?? []).map((nid) => (
            <Badge key={nid} variant="warning">
              {nodeNameMap.get(nid) ?? `服务器 #${nid}`}
            </Badge>
          ))}
        </div>
      </Dialog>
    </>
  )
}
