import { CheckCircle2, Clock, RotateCcw } from 'lucide-react'
import { toast } from 'sonner'
import {
  useConfirmNodePortGuard,
  useNodePortGuard,
  usePortGuardCountdown,
  useRollbackNodePortGuard,
} from '@/api/portGuard'
import { Button } from '@/components/ui/button'

export function PortGuardPendingBanner({
  nodeId,
  portGuardState,
}: {
  nodeId: number
  portGuardState?: string
}) {
  const guardQ = useNodePortGuard(nodeId, { enabled: portGuardState === 'pending' })
  const confirmM = useConfirmNodePortGuard(nodeId)
  const rollbackM = useRollbackNodePortGuard(nodeId)

  const state = guardQ.data?.status.state
  const isPending = state === 'pending'
  const revision = guardQ.data?.revision ?? 0

  const { remainingSec, hasDeadline } = usePortGuardCountdown({
    active: isPending,
    deadlineIn: guardQ.data?.status.deadline_in,
    deadlineAt: guardQ.data?.status.deadline_at,
    anchorKey: guardQ.dataUpdatedAt,
  })

  if (!isPending) return null

  const timedOut = hasDeadline && remainingSec === 0

  const handleConfirm = async () => {
    if (!revision) return
    try {
      await confirmM.mutateAsync(revision)
      toast.success('已确认保留端口防护规则')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '确认失败，请稍后重试')
    }
  }

  const handleRollback = async () => {
    if (!revision) return
    try {
      await rollbackM.mutateAsync(revision)
      toast.success('已立即恢复上一份已确认配置')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '恢复失败')
    }
  }

  return (
    <div
      role="alert"
      data-testid="port-guard-pending-banner"
      className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-warning-border bg-warning-soft px-4 py-3 text-[12.5px] text-warning"
    >
      <div className="flex min-w-0 items-start gap-2.5">
        <Clock className="mt-0.5 size-4 shrink-0" />
        <div className="flex flex-col gap-0.5">
          <div className="font-semibold text-foreground">
            {timedOut ? (
              '端口防护确认已超时，已自动恢复（正在同步最新状态）'
            ) : (
              <>
                端口防护待确认：剩余{' '}
                <span className="tabular-mono font-bold text-destructive">{remainingSec} 秒</span>
                ，超时将自动恢复
              </>
            )}
          </div>
          <div className="text-[12px] text-warning">
            请新开一个 SSH 窗口测试能否登录（已有连接不会断，不能作数），确认可登录后再点保留。
          </div>
        </div>
      </div>

      {!timedOut && (
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            size="xs"
            variant="outline"
            disabled={rollbackM.isPending || confirmM.isPending}
            onClick={() => void handleRollback()}
          >
            <RotateCcw className="size-3" />
            {rollbackM.isPending ? '恢复中...' : '立即恢复'}
          </Button>
          <Button
            size="xs"
            variant="default"
            disabled={confirmM.isPending || rollbackM.isPending}
            onClick={() => void handleConfirm()}
          >
            <CheckCircle2 className="size-3" />
            {confirmM.isPending ? '确认中...' : '能登录，确认保留'}
          </Button>
        </div>
      )}
    </div>
  )
}
