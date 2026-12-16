import { useEffect, useMemo, useRef, useState } from 'react'
import { toast } from 'sonner'
import { useUpdateIPBlock, type IPBlockItem } from '@/api/ipBlocks'
import { useNodes } from '@/api/nodes'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SwitchField } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'
import { formatDisplayPrefix, formatRemainingTime } from '@/lib/ipBlockUtils'
import { useModalDirty } from '@/lib/useDirtyForm'

export interface IPBlockEditDialogProps {
  item: IPBlockItem | null
  onClose: () => void
}

type ExpiryMode = 'keep' | '0' | '60' | '1440' | '10080' | '43200' | 'custom'

const EXPIRY_OPTIONS: Array<{ value: ExpiryMode; label: string }> = [
  { value: 'keep', label: '保持不变' },
  { value: '60', label: '重置为 1 小时' },
  { value: '1440', label: '重置为 1 天' },
  { value: '10080', label: '重置为 7 天' },
  { value: '43200', label: '重置为 30 天' },
  { value: '0', label: '设为永久' },
  { value: 'custom', label: '自定义' },
]

export function IPBlockEditDialog({ item, onClose }: IPBlockEditDialogProps) {
  const nodesQ = useNodes()
  const updateM = useUpdateIPBlock()

  const [remark, setRemark] = useState('')
  const [scope, setScope] = useState<'all' | 'selected'>('all')
  const [selectedNodeIds, setSelectedNodeIds] = useState<number[]>([])
  const [enabled, setEnabled] = useState(true)
  const [expiryMode, setExpiryMode] = useState<ExpiryMode>('keep')
  const [customMinutes, setCustomMinutes] = useState('1440')

  const { dirty: isDirty, rebaseline } = useModalDirty(Boolean(item), {
    remark,
    scope,
    selectedNodeIds: [...selectedNodeIds].sort((a, b) => a - b),
    enabled,
    expiryMode,
    customMinutes,
  })
  const initItemIdRef = useRef<number | null>(null)
  const itemId = item?.id ?? null

  useEffect(() => {
    if (!item) {
      initItemIdRef.current = null
      return
    }
    if (initItemIdRef.current === item.id) return
    initItemIdRef.current = item.id
    setRemark(item.remark ?? '')
    setScope(item.all_nodes ? 'all' : 'selected')
    setSelectedNodeIds(item.all_nodes ? [] : item.node_ids)
    setEnabled(item.enabled)
    setExpiryMode('keep')
    setCustomMinutes('1440')
    rebaseline()
    // 仅在切换编辑对象时初始化，避免 refetch 新对象引用冲掉未保存输入
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [itemId, rebaseline])

  const nodes = nodesQ.data ?? []

  const currentExpiryLabel = useMemo(() => {
    if (!item) return ''
    return formatRemainingTime(item.expires_at, Math.floor(Date.now() / 1000)).label
  }, [item])

  const customValid =
    expiryMode !== 'custom' ||
    (Number.isInteger(Number(customMinutes.trim())) && Number(customMinutes.trim()) >= 1)

  const canSubmit =
    Boolean(item) &&
    !updateM.isPending &&
    customValid &&
    (scope === 'all' || selectedNodeIds.length > 0)

  const toggleNode = (id: number) => {
    setSelectedNodeIds((prev) =>
      prev.includes(id) ? prev.filter((n) => n !== id) : [...prev, id],
    )
  }

  const handleSave = async () => {
    if (!item || !canSubmit) return
    const data: {
      remark: string
      node_ids: number[]
      enabled: boolean
      expires_at?: number
    } = {
      remark: remark.trim(),
      node_ids: scope === 'all' ? [] : selectedNodeIds,
      enabled,
    }
    if (expiryMode === '0') {
      data.expires_at = 0
    } else if (expiryMode === 'custom') {
      data.expires_at = Math.floor(Date.now() / 1000) + Number(customMinutes.trim()) * 60
    } else if (expiryMode !== 'keep') {
      data.expires_at = Math.floor(Date.now() / 1000) + Number(expiryMode) * 60
    }

    try {
      await updateM.mutateAsync({ id: item.id, data })
      toast.success('IP 屏蔽规则已更新')
      onClose()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '更新失败')
    }
  }

  return (
    <Dialog
      open={Boolean(item)}
      onOpenChange={(next) => {
        if (!next && !updateM.isPending) onClose()
      }}
      dirty={isDirty}
      closeable={!updateM.isPending}
      title="编辑 IP 屏蔽"
      description={item ? `规则对象：${formatDisplayPrefix(item.prefix)}` : undefined}
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose} disabled={updateM.isPending}>
            取消
          </Button>
          <Button variant="default" onClick={() => void handleSave()} disabled={!canSubmit}>
            {updateM.isPending ? '保存中…' : '保存'}
          </Button>
        </>
      )}
    >
      {item && (
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2 text-[12px]">
            <span className="font-mono font-semibold text-foreground">
              {formatDisplayPrefix(item.prefix)}
            </span>
            <span className="text-muted-foreground">当前剩余：{currentExpiryLabel}</span>
          </div>

          <SwitchField
            title="启用规则"
            description="停用后保留记录但不再在服务器生效"
            checked={enabled}
            onChange={setEnabled}
          />

          <div className="flex flex-col gap-2">
            <Label>生效服务器范围</Label>
            <SegmentedControl
              value={scope}
              onChange={setScope}
              items={[
                { value: 'all', label: '全部服务器' },
                { value: 'selected', label: '指定服务器' },
              ]}
            />
            {scope === 'selected' && (
              <div className="flex flex-wrap gap-2 rounded-[8px] border border-border bg-muted/30 p-3">
                {nodes.map((n) => (
                  <label
                    key={n.id}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-[12px] text-foreground transition-colors hover:bg-accent"
                  >
                    <input
                      type="checkbox"
                      checked={selectedNodeIds.includes(n.id)}
                      onChange={() => toggleNode(n.id)}
                      className="size-3.5 accent-primary"
                    />
                    <span>{n.name}</span>
                  </label>
                ))}
                {selectedNodeIds.length === 0 && (
                  <p className="m-0 w-full text-[11px] text-destructive">请至少选择一台服务器</p>
                )}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-2">
            <Label>到期时间</Label>
            <div className="flex flex-wrap gap-1.5">
              {EXPIRY_OPTIONS.map((opt) => (
                <Button
                  key={opt.value}
                  type="button"
                  size="xs"
                  variant={expiryMode === opt.value ? 'default' : 'outline'}
                  onClick={() => setExpiryMode(opt.value)}
                >
                  {opt.label}
                </Button>
              ))}
            </div>
            {expiryMode === 'custom' && (
              <div className="flex items-center gap-2">
                <Input
                  type="number"
                  min={1}
                  step={1}
                  value={customMinutes}
                  onChange={(e) => setCustomMinutes(e.target.value)}
                  className="w-[160px]"
                  aria-label="重置屏蔽分钟数"
                />
                <span className="text-[12px] text-muted-foreground">分钟后过期</span>
              </div>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ipblock-edit-remark">备注</Label>
            <Input
              id="ipblock-edit-remark"
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              placeholder="输入屏蔽说明或备注"
              maxLength={200}
            />
          </div>
        </div>
      )}
    </Dialog>
  )
}
