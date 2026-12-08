import { useState } from 'react'
import { AlertTriangle, Calendar, Gauge, RotateCcw } from 'lucide-react'
import { toast } from 'sonner'
import { useNodeQuota, useResetNodeQuota, type NodeItem } from '@/api/nodes'
import { ApiError } from '@/api/http'
import { fmtBytes } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { QuotaProgressBar } from '@/components/common/QuotaProgressBar'
import { fmtDateYMD } from '@/components/common/dateRange'

const MODE_LABEL: Record<string, string> = {
  both: '双向合计',
  max: '取较大方向',
  up: '仅上行',
  down: '仅下行',
}

export function NodeQuotaCard({
  node,
  onEditClick,
}: {
  node: NodeItem
  onEditClick: () => void
}) {
  const quotaQ = useNodeQuota(node.id)
  const resetQuota = useResetNodeQuota(node.id)
  const [confirmReset, setConfirmReset] = useState(false)

  const report = quotaQ.data
  const current = report?.current ?? node.quota
  const forecast = report?.forecast
  const periods = report?.periods ?? []

  const quotaBytes = current?.quota_bytes ?? node.quota_bytes ?? 0
  const usedBytes = current?.used_bytes ?? 0
  const exceeded = current?.exceeded ?? Boolean(node.quota_exceeded)
  const action = current?.quota_action ?? node.quota_action ?? 'none'
  const pausedByQuota = exceeded && action === 'disable_inbounds'
  const renewPrice = current?.renew_price || node.renew_price || ''
  const renewAt = current?.renew_at || node.renew_at || 0

  const handleReset = async () => {
    try {
      await resetQuota.mutateAsync()
      setConfirmReset(false)
      toast.success('已清零本周期计量用量')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '清零用量失败')
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <Gauge className="size-4" />
            <span>服务器流量额度</span>
            {pausedByQuota ? (
              <Badge variant="destructive">因超额已暂停</Badge>
            ) : exceeded ? (
              <Badge variant="destructive">已超额</Badge>
            ) : forecast?.will_exceed_before_reset || current?.will_exceed_before_reset ? (
              <Badge variant="destructive">预计重置前用完</Badge>
            ) : quotaBytes > 0 ? (
              <Badge variant="teal">每月 {current?.quota_reset_day ?? node.quota_reset_day ?? 1} 日重置</Badge>
            ) : (
              <Badge variant="default">不限量</Badge>
            )}
          </CardTitle>
          <CardDescription>
            基于节点网卡累计流量按周期计量，斜纹段表示按近 7 日均值推算至重置日的预测用量
          </CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="xs" onClick={onEditClick}>
            配置额度
          </Button>
          {quotaBytes > 0 && (
            <Button
              variant="outline"
              size="xs"
              onClick={() => setConfirmReset(true)}
            >
              <RotateCcw className="size-3.5" />
              清零本周期用量
            </Button>
          )}
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        {pausedByQuota && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-destructive-border bg-destructive-soft px-3.5 py-2.5 text-[12.5px] text-destructive">
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <div>
                <div className="font-semibold">因超额已暂停：该节点全部入站已停止下发</div>
                <div className="mt-0.5">
                  {current?.exceeded_reason || node.quota_exceeded_reason || '本周期用量已达上限，等待下周期重置，或清零本周期用量 / 提高额度后自动恢复。'}
                </div>
              </div>
            </div>
            <Button variant="destructive-outline" size="xs" onClick={() => setConfirmReset(true)}>
              清零并恢复
            </Button>
          </div>
        )}

        {quotaQ.isLoading && !current ? (
          <Skeleton className="h-14 w-full" />
        ) : (
          <>
            <QuotaProgressBar
              usedBytes={usedBytes}
              quotaBytes={quotaBytes}
              projectedBytes={forecast?.projected_bytes}
              exceeded={exceeded}
              willExceedBeforeReset={
                forecast?.will_exceed_before_reset ?? current?.will_exceed_before_reset
              }
              estimatedExhaustedAt={
                forecast?.estimated_exhausted_at || current?.estimated_exhausted_at
              }
            />

            <div className="tabular-mono flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[12px] text-muted-foreground">
              {current && current.period_start > 0 && (
                <span className="inline-flex items-center gap-1.5">
                  <Calendar className="size-3.5" />
                  本周期：{fmtDateYMD(current.period_start)} ~ {fmtDateYMD(current.period_end)}
                </span>
              )}
              <span>
                计量：{MODE_LABEL[current?.quota_mode ?? node.quota_mode ?? 'both'] ?? '双向合计'}
              </span>
              {current && (
                <span>
                  网卡 RX {fmtBytes(current.rx_bytes)} / TX {fmtBytes(current.tx_bytes)}
                </span>
              )}
              {(current?.quota_calib_bytes ?? 0) !== 0 && (
                <span>
                  校准值：{(current!.quota_calib_bytes > 0 ? '+' : '')}
                  {fmtBytes(current!.quota_calib_bytes)}
                </span>
              )}
              {forecast && forecast.avg_daily_bytes > 0 && (
                <span>近 {forecast.window_days} 日均 {fmtBytes(forecast.avg_daily_bytes)}/天</span>
              )}
              {renewPrice && <span>续费：{renewPrice}</span>}
              {renewAt > 0 && <span>到期：{fmtDateYMD(renewAt)}</span>}
            </div>
          </>
        )}

        {periods.length > 0 && (
          <div className="flex flex-col gap-2 border-t border-border pt-3">
            <div className="text-[12.5px] font-semibold text-foreground">
              往期结余（最近 {periods.length} 个周期）
            </div>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>计费周期</TableHead>
                    <TableHead>已用 / 额度</TableHead>
                    <TableHead>结余</TableHead>
                    <TableHead>计量方式</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {periods.map((p) => {
                    const rem = p.quota_bytes > 0 ? p.quota_bytes - p.used_bytes : 0
                    return (
                      <TableRow key={p.id}>
                        <TableCell className="tabular-mono text-[12px]">
                          {fmtDateYMD(p.period_start)} ~ {fmtDateYMD(p.period_end)}
                        </TableCell>
                        <TableCell className="tabular-mono text-[12px]">
                          {fmtBytes(p.used_bytes)} / {p.quota_bytes > 0 ? fmtBytes(p.quota_bytes) : '不限'}
                        </TableCell>
                        <TableCell className="tabular-mono text-[12px]">
                          {p.quota_bytes <= 0 ? (
                            '—'
                          ) : rem >= 0 ? (
                            <span className="text-success">余 {fmtBytes(rem)}</span>
                          ) : (
                            <span className="text-destructive">超 {fmtBytes(-rem)}</span>
                          )}
                        </TableCell>
                        <TableCell className="text-[12px] text-muted-foreground">
                          {MODE_LABEL[p.quota_mode] ?? p.quota_mode}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
            <div className="flex flex-col gap-2 md:hidden">
              {periods.map((p) => {
                const rem = p.quota_bytes > 0 ? p.quota_bytes - p.used_bytes : 0
                return (
                  <div key={p.id} className="rounded-[8px] border border-border bg-muted/40 p-2.5 text-[12px]">
                    <div className="tabular-mono font-medium text-foreground">
                      {fmtDateYMD(p.period_start)} ~ {fmtDateYMD(p.period_end)}
                    </div>
                    <div className="tabular-mono mt-1 flex flex-wrap items-center justify-between gap-1 text-muted-foreground">
                      <span>
                        {fmtBytes(p.used_bytes)} / {p.quota_bytes > 0 ? fmtBytes(p.quota_bytes) : '不限'}
                      </span>
                      <span>
                        {p.quota_bytes <= 0 ? '—' : rem >= 0 ? `余 ${fmtBytes(rem)}` : `超 ${fmtBytes(-rem)}`}
                      </span>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </CardContent>

      <ConfirmDialog
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title="清零本周期计量用量"
        description={`确定将节点「${node.name}」的本周期计量用量归零吗？历史明细不会丢失；若此前因超额暂停了入站，将自动恢复下发。`}
        confirmLabel="确认清零"
        loading={resetQuota.isPending}
        onConfirm={() => void handleReset()}
      />
    </Card>
  )
}
