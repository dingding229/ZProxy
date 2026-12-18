import { useEffect, useMemo, useState } from 'react'
import {
  CheckCircle2,
  Eye,
  RefreshCw,
  ShieldBan,
  Trash2,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useClearIPBlockCandidates,
  useDeleteIPBlockCandidate,
  useIPBlockCandidates,
  useIPBlockSettings,
  useUpdateIPBlockSettings,
  type IPBlockCandidate,
} from '@/api/ipBlocks'
import { IpWithGeo } from '@/components/IpWithGeo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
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
import { formatDisplayPrefix, stripCIDRMask } from '@/lib/ipBlockUtils'
import { IPBlockAddDialog } from './IPBlockAddDialog'

const PAGE_SIZE = 20

export function IPBlockCandidatesCard({ alwaysShow = false }: { alwaysShow?: boolean }) {
  const [page, setPage] = useState(1)
  const [blockTarget, setBlockTarget] = useState<IPBlockCandidate | null>(null)
  const [clearOpen, setClearOpen] = useState(false)

  const settingsQ = useIPBlockSettings()
  const candidatesQ = useIPBlockCandidates({ page, page_size: PAGE_SIZE })
  const deleteM = useDeleteIPBlockCandidate()
  const clearM = useClearIPBlockCandidates()
  const updateSettingsM = useUpdateIPBlockSettings()

  const items = useMemo(() => candidatesQ.data?.items ?? [], [candidatesQ.data?.items])
  const total = candidatesQ.data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  useEffect(() => {
    if (candidatesQ.data && page > totalPages) {
      setPage(totalPages)
    }
  }, [candidatesQ.data, page, totalPages])
  const autoMode = settingsQ.data?.auto_mode ?? 'off'
  const knownIpDays = settingsQ.data?.known_ip_days ?? 30

  // 模式为关闭且无候选时不显示（作为独立页签打开时始终显示）
  if (!alwaysShow && autoMode === 'off' && total === 0 && !candidatesQ.isLoading && !candidatesQ.isError) {
    return null
  }

  const handleIgnore = async (c: IPBlockCandidate) => {
    try {
      await deleteM.mutateAsync(c.id)
      toast.success(`已忽略 ${formatDisplayPrefix(c.prefix)}`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '操作失败')
    }
  }

  const handleAddWhitelist = async (c: IPBlockCandidate) => {
    const settings = settingsQ.data
    if (!settings) {
      toast.error('设置尚未加载完成，请稍后重试')
      return
    }
    const entry = formatDisplayPrefix(c.prefix)
    const nextWhitelist = Array.from(new Set([...(settings.whitelist ?? []), entry]))
    try {
      await updateSettingsM.mutateAsync({
        auto_mode: settings.auto_mode,
        fail_threshold: settings.fail_threshold,
        scan_ports: settings.scan_ports,
        window_min: settings.window_min,
        ban_min: settings.ban_min,
        auto_scope: settings.auto_scope,
        known_ip_days: settings.known_ip_days,
        ipv6_prefix: settings.ipv6_prefix === 128 ? 128 : 64,
        whitelist: nextWhitelist,
      })
      try {
        await deleteM.mutateAsync(c.id)
      } catch {
        // 已成功加入白名单，移除候选失败不阻断提示
      }
      toast.success(`已将 ${entry} 加入自动屏蔽白名单`)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '加入白名单失败')
    }
  }

  const handleClear = async () => {
    try {
      await clearM.mutateAsync()
      toast.success('已清空待确认列表')
      setPage(1)
      setClearOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '清空失败')
    }
  }

  const busy = deleteM.isPending || updateSettingsM.isPending || clearM.isPending

  return (
    <>
      <Card>
        <CardHeader className="flex-wrap gap-3">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Eye className="size-4 text-muted-foreground" />
              待确认
              {total > 0 && (
                <Badge variant="warning" className="tabular-mono">
                  {total}
                </Badge>
              )}
            </CardTitle>
            <CardDescription>
              试运行命中的来源 IP 与触发老用户保护未封禁的记录（保留 7 天，最多 1000 条）
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {total > 0 && (
              <Button
                size="sm"
                variant="outline"
                className="text-destructive hover:text-destructive"
                onClick={() => setClearOpen(true)}
                disabled={busy}
              >
                <Trash2 className="size-3.5" />
                清空
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              onClick={() => void candidatesQ.refetch()}
              disabled={candidatesQ.isFetching}
            >
              <RefreshCw className={`size-3.5 ${candidatesQ.isFetching ? 'animate-spin' : ''}`} />
              刷新
            </Button>
          </div>
        </CardHeader>

        <CardContent className="p-0">
          {candidatesQ.isLoading ? (
            <div className="flex flex-col gap-2.5 p-4">
              {[0, 1].map((i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : candidatesQ.isError ? (
            <div className="p-4">
              <ErrorState
                title="加载待确认列表失败"
                message={candidatesQ.error instanceof Error ? candidatesQ.error.message : '请稍后重试'}
                onRetry={() => void candidatesQ.refetch()}
              />
            </div>
          ) : items.length === 0 ? (
            <EmptyState
              icon={<Eye />}
              title="暂无待确认记录"
              description={
                autoMode === 'observe'
                  ? '当前处于「试运行」模式，触发阈值的来源 IP 将显示在这里供核查。'
                  : '触发老用户保护跳过封禁的来源 IP 将显示在这里供核查。'
              }
            />
          ) : (
            <>
              {/* 桌面端表格 */}
              <div className="hidden overflow-x-auto md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>IP / 网段</TableHead>
                      <TableHead>归属地</TableHead>
                      <TableHead>服务器</TableHead>
                      <TableHead className="text-right">失败次数</TableHead>
                      <TableHead>判定</TableHead>
                      <TableHead>最近时间</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {items.map((c) => {
                      const displayPrefix = formatDisplayPrefix(c.prefix)
                      const ipForGeo = stripCIDRMask(c.prefix)
                      const isKnown = c.verdict === 'known_user'
                      return (
                        <TableRow key={c.id}>
                          <TableCell className="font-mono text-[12px] font-medium text-foreground">
                            {displayPrefix}
                          </TableCell>
                          <TableCell className="text-[12px] text-muted-foreground">
                            {c.protected ? '受保护地址' : <IpWithGeo ip={ipForGeo} geoOnly />}
                          </TableCell>
                          <TableCell className="text-[12px] text-foreground-secondary">
                            {c.node_name || (c.node_id ? `#${c.node_id}` : '—')}
                          </TableCell>
                          <TableCell className="tabular-mono text-right text-[12px]">
                            <div className="font-medium text-foreground">{c.fail_count} 次</div>
                            <div className="text-[11px] text-muted-foreground">
                              {[
                                c.port_count > 0 ? `${c.port_count} 端口` : '',
                                c.trigger_count > 1 ? `触发 ${c.trigger_count} 次` : '',
                              ]
                                .filter(Boolean)
                                .join(' · ') || '—'}
                            </div>
                          </TableCell>
                          <TableCell className="max-w-[280px] text-[12px]">
                            <div className="flex flex-col items-start gap-1">
                              <Badge variant={isKnown ? 'info' : 'warning'}>
                                {isKnown ? '老用户保护（未屏蔽）' : '试运行（拟屏蔽）'}
                              </Badge>
                              {isKnown ? (
                                <div className="text-[11px] leading-snug text-muted-foreground">
                                  {c.users.length > 0 && (
                                    <div className="font-medium text-foreground-secondary">
                                      关联用户：{c.users.map((u) => u.name).join('、')}
                                    </div>
                                  )}
                                  <div>
                                    近 {knownIpDays} 天内有已认证用户使用，已自动跳过以免误伤
                                  </div>
                                </div>
                              ) : (
                                c.reason && (
                                  <div className="truncate text-[11px] text-muted-foreground" title={c.reason}>
                                    {c.reason}
                                  </div>
                                )
                              )}
                            </div>
                          </TableCell>
                          <TableCell
                            className="tabular-mono whitespace-nowrap text-[12px] text-muted-foreground"
                            title={c.last_seen > 0 ? fmtTime(c.last_seen, 'full') : undefined}
                          >
                            {c.last_seen > 0 ? fmtTime(c.last_seen, 'relative') : '—'}
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="inline-flex flex-wrap items-center justify-end gap-1">
                              {!c.protected && (<Button
                                size="xs"
                                variant="destructive-outline"
                                disabled={busy}
                                onClick={() => setBlockTarget(c)}
                              >
                                <ShieldBan className="size-3" />
                                屏蔽
                              </Button>)}
                              <Button
                                size="xs"
                                variant="outline"
                                disabled={busy}
                                onClick={() => void handleAddWhitelist(c)}
                              >
                                <CheckCircle2 className="size-3" />
                                加入白名单
                              </Button>
                              <Button
                                size="xs"
                                variant="ghost"
                                disabled={busy}
                                onClick={() => void handleIgnore(c)}
                              >
                                <X className="size-3" />
                                忽略
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>

              {/* 移动端卡片列表 */}
              <div className="flex flex-col gap-2.5 p-3 md:hidden">
                {items.map((c) => {
                  const displayPrefix = formatDisplayPrefix(c.prefix)
                  const ipForGeo = stripCIDRMask(c.prefix)
                  const isKnown = c.verdict === 'known_user'
                  return (
                    <div
                      key={c.id}
                      className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/25 p-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="break-all font-mono text-[13px] font-semibold text-foreground">
                            {displayPrefix}
                          </div>
                          <div className="mt-0.5 text-[11px] text-muted-foreground">
                            {c.protected ? '受保护地址' : <IpWithGeo ip={ipForGeo} geoOnly />}
                          </div>
                        </div>
                        <Badge variant={isKnown ? 'info' : 'warning'} className="shrink-0">
                          {isKnown ? '老用户保护' : '拟屏蔽'}
                        </Badge>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                        <span>服务器：{c.node_name || (c.node_id ? `#${c.node_id}` : '—')}</span>
                        <span className="tabular-mono">
                          失败 {c.fail_count} 次
                          {c.port_count > 0 ? ` · ${c.port_count} 端口` : ''}
                        </span>
                        {c.last_seen > 0 && (
                          <span className="tabular-mono">{fmtTime(c.last_seen, 'relative')}</span>
                        )}
                      </div>

                      {isKnown ? (
                        <div className="rounded-[6px] border border-primary/20 bg-primary-soft px-2.5 py-1.5 text-[11px] leading-snug text-primary-ink">
                          {c.users.length > 0 && (
                            <div className="font-medium">
                              关联用户：{c.users.map((u) => u.name).join('、')}
                            </div>
                          )}
                          <div>近 {knownIpDays} 天内有已认证用户使用，自动屏蔽已跳过以免误伤</div>
                        </div>
                      ) : (
                        c.reason && (
                          <div className="break-words text-[12px] text-foreground-secondary">
                            {c.reason}
                          </div>
                        )
                      )}

                      <div className="flex flex-wrap items-center justify-end gap-1.5 border-t border-border pt-2">
                        {!c.protected && (<Button
                          size="xs"
                          variant="destructive-outline"
                          disabled={busy}
                          onClick={() => setBlockTarget(c)}
                        >
                          屏蔽
                        </Button>)}
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={busy}
                          onClick={() => void handleAddWhitelist(c)}
                        >
                          加入白名单
                        </Button>
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={busy}
                          onClick={() => void handleIgnore(c)}
                        >
                          忽略
                        </Button>
                      </div>
                    </div>
                  )
                })}
              </div>

              {total > PAGE_SIZE && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-3 text-[12px] text-muted-foreground">
                  <span className="tabular-mono">
                    第 {page} / {totalPages} 页（共 {total} 条）
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      上一页
                    </Button>
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={page >= totalPages}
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

      <IPBlockAddDialog
        open={blockTarget !== null}
        onOpenChange={(open) => {
          if (!open) setBlockTarget(null)
        }}
        initialPrefix={blockTarget ? formatDisplayPrefix(blockTarget.prefix) : ''}
        defaultDurationMin={1440}
        defaultRemark={blockTarget?.reason ?? ''}
      />

      <ConfirmDialog
        open={clearOpen}
        onOpenChange={setClearOpen}
        title="清空待确认列表"
        description={`确定清空全部 ${total} 条待确认记录吗？该操作不会影响已生效的 IP 屏蔽规则。`}
        confirmLabel="清空"
        loading={clearM.isPending}
        onConfirm={() => void handleClear()}
      />
    </>
  )
}
