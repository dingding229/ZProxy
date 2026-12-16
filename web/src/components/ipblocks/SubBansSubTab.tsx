import { useState, type FormEvent } from 'react'
import { Ban, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import {
  useAddSubIPBan,
  useDeleteSubIPBan,
  useSubIPBans,
  type SubIPBan,
} from '@/api/subSecurity'
import { IpWithGeo } from '@/components/IpWithGeo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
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

export function SubBansSubTab() {
  const bansQ = useSubIPBans()
  const addBanMut = useAddSubIPBan()
  const delBanMut = useDeleteSubIPBan()

  const [banDialogOpen, setBanDialogOpen] = useState(false)
  const [banIp, setBanIp] = useState('')
  const [banDuration, setBanDuration] = useState('60')
  const [banReason, setBanReason] = useState('')
  const [unbanTarget, setUnbanTarget] = useState<SubIPBan | null>(null)

  const handleAddBan = async (e: FormEvent) => {
    e.preventDefault()
    const cleanIp = banIp.trim()
    if (!cleanIp) {
      toast.error('请输入要封禁的 IP 地址')
      return
    }
    const dur = Number(banDuration || 0)
    if (!Number.isInteger(dur) || dur < 0 || dur > 525600) {
      toast.error('封禁时长须为 0（永久）或 1–525600 分钟')
      return
    }
    try {
      await addBanMut.mutateAsync({
        ip: cleanIp,
        duration_min: dur,
        reason: banReason.trim(),
      })
      toast.success(`已封禁订阅访问 IP ${cleanIp}`)
      setBanDialogOpen(false)
      setBanIp('')
      setBanDuration('60')
      setBanReason('')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '添加封禁失败')
    }
  }

  const handleUnban = async () => {
    if (!unbanTarget) return
    try {
      await delBanMut.mutateAsync(unbanTarget.id)
      toast.success(`已解封订阅访问 IP ${unbanTarget.ip}`)
      setUnbanTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '解封失败')
    }
  }

  const bans = bansQ.data ?? []
  const [page, setPage] = useState(1)
  const PAGE_SIZE = 50
  const totalPages = Math.max(1, Math.ceil(bans.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pagedBans = bans.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)

  return (
    <>
      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Ban className="size-4 text-destructive" />
              订阅封禁列表
            </CardTitle>
            <CardDescription>
              拦截的是「拉订阅」：被封禁的 IP 无法拉取订阅链接，不影响其连接服务器。
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => void bansQ.refetch()}
              disabled={bansQ.isFetching}
            >
              <RefreshCw className={`size-3.5 ${bansQ.isFetching ? 'animate-spin' : ''}`} />
              刷新
            </Button>
            <Button
              variant="default"
              size="sm"
              onClick={() => {
                setBanIp('')
                setBanDuration('60')
                setBanReason('')
                setBanDialogOpen(true)
              }}
            >
              <Plus className="size-3.5" />
              手动封禁 IP
            </Button>
          </div>
        </CardHeader>

        <CardContent className="p-0">
          {bansQ.isLoading ? (
            <div className="flex flex-col gap-2.5 p-4">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : bansQ.isError ? (
            <div className="p-4">
              <ErrorState
                title="加载订阅封禁列表失败"
                message={bansQ.error instanceof Error ? bansQ.error.message : '请稍后重试'}
                onRetry={() => void bansQ.refetch()}
              />
            </div>
          ) : bans.length === 0 ? (
            <EmptyState
              icon={<Ban />}
              title="当前没有订阅封禁记录"
              description="当有 IP 暴力探测订阅链接被自动封禁，或手动添加订阅封禁时，会显示在这里。"
            />
          ) : (
            <>
              <div className="hidden overflow-x-auto md:block">
                <Table className="min-w-[680px]">
                  <TableHeader>
                    <TableRow>
                      <TableHead>IP</TableHead>
                      <TableHead>来源</TableHead>
                      <TableHead>原因</TableHead>
                      <TableHead>封禁时间</TableHead>
                      <TableHead>到期时间</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {pagedBans.map((b) => (
                      <TableRow key={b.id}>
                        <TableCell className="whitespace-nowrap">
                          <IpWithGeo ip={b.ip} />
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant={b.source === 'auto' ? 'warning' : 'default'}>
                            {b.source === 'auto' ? `自动（${b.attempts}次）` : '手动'}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-[220px] truncate text-[12px] text-muted-foreground">
                          {b.reason || '—'}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                          {b.banned_at > 0 ? fmtTime(b.banned_at, 'full') : '—'}
                        </TableCell>
                        <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                          {b.expires_at > 0 ? fmtTime(b.expires_at, 'full') : '永久'}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          <Button variant="outline" size="xs" onClick={() => setUnbanTarget(b)}>
                            <Trash2 className="size-3" />
                            解封
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              <div className="flex flex-col gap-2.5 p-3 md:hidden">
                {pagedBans.map((b) => (
                  <div
                    key={b.id}
                    className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/25 p-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <IpWithGeo ip={b.ip} inline />
                      <Badge variant={b.source === 'auto' ? 'warning' : 'default'} className="shrink-0">
                        {b.source === 'auto' ? `自动（${b.attempts}次）` : '手动'}
                      </Badge>
                    </div>
                    {b.reason && (
                      <div className="break-words text-[12px] text-foreground-secondary">
                        {b.reason}
                      </div>
                    )}
                    <div className="flex items-center justify-between gap-2 border-t border-border pt-2 text-[11px] text-muted-foreground">
                      <span className="tabular-mono">
                        到期：{b.expires_at > 0 ? fmtTime(b.expires_at, 'full') : '永久'}
                      </span>
                      <Button variant="outline" size="xs" onClick={() => setUnbanTarget(b)}>
                        解封
                      </Button>
                    </div>
                  </div>
                ))}
              </div>

              {totalPages > 1 && (
                <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-[12px] text-muted-foreground">
                  <span>
                    第 {safePage} / {totalPages} 页 · 共 {bans.length} 条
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

      <Dialog
        open={banDialogOpen}
        onOpenChange={setBanDialogOpen}
        dirty={Boolean(banIp.trim() || banReason.trim() || banDuration !== '60')}
        closeable={!addBanMut.isPending}
        title="手动封禁订阅访问 IP"
        description="仅阻止该 IP 拉取订阅链接，不影响服务器代理连接。"
        footer={({ requestClose }) => (
          <>
            <Button
              variant="outline"
              onClick={requestClose}
              disabled={addBanMut.isPending}
            >
              取消
            </Button>
            <Button
              type="submit"
              form="add-sub-ban-form"
              variant="destructive"
              disabled={addBanMut.isPending}
            >
              {addBanMut.isPending ? '封禁中…' : '确认封禁'}
            </Button>
          </>
        )}
      >
        <form
          id="add-sub-ban-form"
          onSubmit={(e) => void handleAddBan(e)}
          className="flex flex-col gap-3.5"
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ban-ip">IP 地址（IPv4 或 IPv6）</Label>
            <Input
              id="ban-ip"
              className="tabular-mono"
              value={banIp}
              onChange={(e) => setBanIp(e.target.value)}
              placeholder="例如：203.0.113.77"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ban-duration">封禁时长（分钟，0 = 永久）</Label>
            <Input
              id="ban-duration"
              type="number"
              min={0}
              max={525600}
              className="tabular-mono"
              value={banDuration}
              onChange={(e) => setBanDuration(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ban-reason">封禁原因（可选）</Label>
            <Input
              id="ban-reason"
              value={banReason}
              onChange={(e) => setBanReason(e.target.value)}
              placeholder="例如：异常拉取订阅链接"
            />
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(unbanTarget)}
        onOpenChange={(v) => {
          if (!v) setUnbanTarget(null)
        }}
        title="解封订阅访问 IP"
        description={unbanTarget ? `解封后 ${unbanTarget.ip} 将立即恢复访问订阅接口。` : ''}
        confirmLabel="确认解封"
        loading={delBanMut.isPending}
        onConfirm={() => void handleUnban()}
      />
    </>
  )
}
