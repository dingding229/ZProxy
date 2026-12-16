import { useMemo, useState } from 'react'
import { ArrowUpCircle, CheckCircle2, Loader2, WifiOff } from 'lucide-react'
import { toast } from 'sonner'
import {
  formatUpgradeError,
  isUpgradeInProgress,
  type NodeItem,
} from '@/api/nodes'
import {
  useBatchUpgradeNodesBatch,
  type BatchUpgradeSkippedItem,
} from '@/api/systemUpdate'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { UpgradeStateBadge } from '@/components/nodes/NodeUpgradeCard'

interface BatchUpgradeDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  nodes: NodeItem[]
  targetVersion: string
}

export function BatchUpgradeDialog({
  open,
  onOpenChange,
  nodes,
  targetVersion,
}: BatchUpgradeDialogProps) {
  const batchMut = useBatchUpgradeNodesBatch()

  const candidateNodes = useMemo(
    () => nodes.filter((n) => n.upgrade_available),
    [nodes],
  )
  const [checkedIds, setCheckedIds] = useState<number[] | null>(null)
  const [dispatchedIds, setDispatchedIds] = useState<number[]>([])
  const [skippedList, setSkippedList] = useState<BatchUpgradeSkippedItem[]>([])

  const effectiveChecked = useMemo(() => {
    if (checkedIds !== null) {
      const valid = new Set(candidateNodes.filter((n) => n.online).map((n) => n.id))
      return checkedIds.filter((id) => valid.has(id))
    }
    return candidateNodes
      .filter((n) => n.online && !isUpgradeInProgress(n.upgrade_state))
      .map((n) => n.id)
  }, [checkedIds, candidateNodes])

  const checkedSet = useMemo(() => new Set(effectiveChecked), [effectiveChecked])
  const skippedMap = useMemo(() => {
    const m = new Map<number, string>()
    for (const s of skippedList) m.set(s.node_id, s.reason)
    return m
  }, [skippedList])

  const toggleNode = (id: number) => {
    setCheckedIds(() => {
      const base = new Set(effectiveChecked)
      if (base.has(id)) base.delete(id)
      else base.add(id)
      return Array.from(base)
    })
  }

  const handleConfirm = async () => {
    const ids = candidateNodes
      .filter((n) => checkedSet.has(n.id) || !n.online)
      .map((n) => n.id)
    if (effectiveChecked.length === 0) {
      toast.warning('请至少勾选一台在线服务器')
      return
    }
    try {
      const res = await batchMut.mutateAsync({
        nodeIDs: ids,
        version: targetVersion,
      })
      setDispatchedIds(res.node_ids ?? [])
      setSkippedList(res.skipped ?? [])
      toast.success(
        `已触发 ${res.node_ids.length} 台服务器升级至 ${res.target_version}${
          (res.skipped?.length ?? 0) > 0 ? `，跳过 ${res.skipped?.length} 个` : ''
        }`,
      )
    } catch (err) {
      toast.error(formatUpgradeError(err))
    }
  }

  const handleClose = (next: boolean) => {
    if (!next) {
      setCheckedIds(null)
      setDispatchedIds([])
      setSkippedList([])
    }
    onOpenChange(next)
  }

  const hasStarted = dispatchedIds.length > 0 || skippedList.length > 0
  const trackingNodes = hasStarted
    ? nodes.filter((n) => dispatchedIds.includes(n.id) || skippedMap.has(n.id))
    : candidateNodes

  return (
    <Dialog
      open={open}
      onOpenChange={handleClose}
      title="批量升级服务器 Agent"
      description={
        targetVersion
          ? `目标版本：${targetVersion}（后台最多 2 台服务器并发升级，离线服务器自动跳过）`
          : '当前无可用的兼容 Agent 版本'
      }
      wide
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <span className="text-[12px] text-muted-foreground">
            {hasStarted
              ? `已下发 ${dispatchedIds.length} 个，跳过 ${skippedList.length} 个`
              : `已勾选 ${effectiveChecked.length} / ${candidateNodes.length} 台待升级服务器`}
          </span>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => handleClose(false)}>
              {hasStarted ? '关闭' : '取消'}
            </Button>
            {!hasStarted && (
              <Button
                variant="default"
                size="sm"
                disabled={batchMut.isPending || effectiveChecked.length === 0 || !targetVersion}
                onClick={() => void handleConfirm()}
              >
                {batchMut.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <ArrowUpCircle className="size-3.5" />
                )}
                开始升级 ({effectiveChecked.length})
              </Button>
            )}
          </div>
        </div>
      }
    >
      {trackingNodes.length === 0 ? (
        <div className="flex flex-col items-center gap-2 py-8 text-center text-[13px] text-muted-foreground">
          <CheckCircle2 className="size-6 text-success" />
          <span>所有服务器均已是最新 Agent 版本</span>
        </div>
      ) : (
        <div className="flex max-h-[340px] flex-col gap-2 overflow-y-auto">
          {trackingNodes.map((n) => {
            const skipReason = skippedMap.get(n.id)
            const offline = !n.online
            return (
              <label
                key={n.id}
                className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/20 px-3 py-2.5 text-[13px]"
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  {!hasStarted && (
                    <input
                      type="checkbox"
                      checked={checkedSet.has(n.id)}
                      disabled={offline || isUpgradeInProgress(n.upgrade_state)}
                      onChange={() => toggleNode(n.id)}
                      className="size-4 cursor-pointer accent-primary disabled:cursor-not-allowed"
                    />
                  )}
                  <div className="min-w-0">
                    <div className="truncate font-medium text-foreground">{n.name}</div>
                    <div className="tabular-mono text-[11.5px] text-muted-foreground">
                      当前：{n.agent_version || '未知'} → 目标：{targetVersion || '—'}
                    </div>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {skipReason ? (
                    <Badge variant="warning">
                      已跳过：{skipReason === 'node is offline' ? '服务器离线' : skipReason}
                    </Badge>
                  ) : offline ? (
                    <Badge variant="warning" className="gap-1">
                      <WifiOff className="size-3" />
                      离线，将跳过
                    </Badge>
                  ) : n.upgrade_state ? (
                    <UpgradeStateBadge state={n.upgrade_state} />
                  ) : (
                    <Badge variant="info">待升级</Badge>
                  )}
                </div>
              </label>
            )
          })}
        </div>
      )}
    </Dialog>
  )
}
