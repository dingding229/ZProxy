import { useState } from 'react'
import { RefreshCw, UserX } from 'lucide-react'
import { toast } from 'sonner'
import { useDeleteKickedIP, useKickedIPs } from '@/api/ipLists'
import { IpWithGeo } from '@/components/IpWithGeo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { fmtTime } from '@/lib/format'
import { formatRemainingTime } from '@/lib/ipBlockUtils'

export function KickedIPsSubTab() {
  const kickedQ = useKickedIPs()
  const delKickM = useDeleteKickedIP()
  const items = kickedQ.data ?? []
  const nowSec = Math.floor(Date.now() / 1000)
  const [page, setPage] = useState(1)
  const PAGE_SIZE = 50
  const totalPages = Math.max(1, Math.ceil(items.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pagedItems = items.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)

  const handleUnkick = async (userId: number, ip: string) => {
    try {
      await delKickM.mutateAsync({ userId, ip })
      toast.success(`已取消踢出 ${ip}，所有服务器将立即放行`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '取消踢出失败')
    }
  }

  return (
    <Card>
      <CardHeader className="flex-wrap gap-3">
        <div>
          <CardTitle className="flex items-center gap-2">
            <UserX className="size-4 text-muted-foreground" />
            踢出的 IP
          </CardTitle>
          <CardDescription>
            针对「某用户的某个 IP 暂时断开」（不影响该 IP 上其他用户），取消后立即对所有服务器生效。
          </CardDescription>
        </div>
        <Button
          size="sm"
          variant="outline"
          onClick={() => void kickedQ.refetch()}
          disabled={kickedQ.isFetching}
        >
          <RefreshCw className={`size-3.5 ${kickedQ.isFetching ? 'animate-spin' : ''}`} />
          刷新
        </Button>
      </CardHeader>

      <CardContent className="p-0">
        {kickedQ.isLoading ? (
          <div className="flex flex-col gap-2.5 p-4">
            {[0, 1, 2].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : kickedQ.isError ? (
          <div className="p-4">
            <ErrorState
              title="加载踢出列表失败"
              message={kickedQ.error instanceof Error ? kickedQ.error.message : '请稍后重试'}
              onRetry={() => void kickedQ.refetch()}
            />
          </div>
        ) : items.length === 0 ? (
          <EmptyState
            icon={<UserX />}
            title="当前没有被临时踢出的 IP"
            description="在用户详情页踢出某来源 IP 后，临时拒绝期间会显示在这里。"
          />
        ) : (
          <>
            <div className="hidden overflow-x-auto md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>用户</TableHead>
                    <TableHead>来源 IP</TableHead>
                    <TableHead>剩余时长</TableHead>
                    <TableHead>到期时间</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {pagedItems.map((k) => {
                    const rem = formatRemainingTime(k.expires_at, nowSec)
                    return (
                      <TableRow key={`${k.user_id}-${k.ip}`}>
                        <TableCell className="text-[13px] font-medium text-foreground">
                          {k.user_name || `用户 #${k.user_id}`}
                        </TableCell>
                        <TableCell>
                          <IpWithGeo ip={k.ip} />
                        </TableCell>
                        <TableCell>
                          <Badge variant={rem.expired ? 'default' : 'warning'}>{rem.label}</Badge>
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground">
                          {k.expires_at > 0 ? fmtTime(k.expires_at, 'full') : '—'}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={delKickM.isPending}
                            onClick={() => void handleUnkick(k.user_id, k.ip)}
                          >
                            取消踢出
                          </Button>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>

            <div className="flex flex-col gap-2.5 p-3 md:hidden">
              {pagedItems.map((k) => {
                const rem = formatRemainingTime(k.expires_at, nowSec)
                return (
                  <div
                    key={`${k.user_id}-${k.ip}`}
                    className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/25 p-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="text-[13px] font-semibold text-foreground">
                        {k.user_name || `用户 #${k.user_id}`}
                      </span>
                      <Badge variant={rem.expired ? 'default' : 'warning'}>{rem.label}</Badge>
                    </div>
                    <IpWithGeo ip={k.ip} inline />
                    <div className="flex items-center justify-between gap-2 border-t border-border pt-2 text-[11px] text-muted-foreground">
                      <span className="tabular-mono">
                        到期：{k.expires_at > 0 ? fmtTime(k.expires_at, 'full') : '—'}
                      </span>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={delKickM.isPending}
                        onClick={() => void handleUnkick(k.user_id, k.ip)}
                      >
                        取消踢出
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>

            {totalPages > 1 && (
              <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-[12px] text-muted-foreground">
                <span>
                  第 {safePage} / {totalPages} 页 · 共 {items.length} 条
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    上一页
                  </Button>
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  >
                    下一页
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
