import { useMemo, useState } from 'react'
import qrcode from 'qrcode-generator'
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Eye,
  History,
  Info,
  Link2,
  QrCode,
  RefreshCw,
  XCircle,
} from 'lucide-react'
import { toast } from 'sonner'
import { useUserSubscription, type UserSubTarget } from '@/api/subscriptions'
import { useGenerateUserSubShortCode } from '@/api/subSecurity'
import { useUpdateUser } from '@/api/users'
import { ApiError } from '@/api/http'
import type { UserDetail } from '@/api/types'
import { fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { MaskedSecret } from '@/components/ui/masked-secret'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'
import { IpWithGeo } from '@/components/IpWithGeo'

type SubTab = 'links' | 'preview' | 'fetches'
type PreviewFilter = 'all' | 'included' | 'filtered'
type SubEntriesMode = 'both' | 'direct' | 'relay'

function SubQRCodeSvg({ value, size = 200 }: { value: string; size?: number }) {
  const { modules, count } = useMemo(() => {
    const qr = qrcode(0, 'M')
    qr.addData(value)
    qr.make()
    const n = qr.getModuleCount()
    const cells: Array<{ r: number; c: number }> = []
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (qr.isDark(r, c)) cells.push({ r, c })
      }
    }
    return { modules: cells, count: n }
  }, [value])

  const quiet = 3
  const vb = count + quiet * 2
  return (
    <svg
      viewBox={`0 0 ${vb} ${vb}`}
      width={size}
      height={size}
      role="img"
      aria-label="订阅二维码"
      className="block shrink-0 rounded-[10px] border border-border bg-white"
    >
      <rect x={0} y={0} width={vb} height={vb} fill="#ffffff" />
      {modules.map(({ r, c }) => (
        <rect key={`${r}-${c}`} x={c + quiet} y={r + quiet} width={1} height={1} fill="#101828" />
      ))}
    </svg>
  )
}

export function UserSubscriptionCard({
  user,
  onRequestResetToken,
}: {
  user: UserDetail
  onRequestResetToken: () => void
}) {
  const [activeTab, setActiveTab] = useState<SubTab>('links')
  const [selectedTarget, setSelectedTarget] = useState<string>('clash')
  const [previewTarget, setPreviewTarget] = useState<string>('clash')
  const [previewFilter, setPreviewFilter] = useState<PreviewFilter>('all')
  const [showRawContent, setShowRawContent] = useState(false)
  const [qrModal, setQrModal] = useState<{ title: string; url: string } | null>(null)

  const subQ = useUserSubscription(user.id)
  const previewQ = useUserSubscription(user.id, {
    preview: true,
    target: previewTarget,
    enabled: activeTab === 'preview',
  })
  const updateUserMut = useUpdateUser(user.id)
  const genShortCodeMut = useGenerateUserSubShortCode(user.id)

  const sub = subQ.data
  const targets = useMemo(() => sub?.targets ?? [], [sub?.targets])
  const fetches = useMemo(() => sub?.fetches ?? [], [sub?.fetches])
  const subEntries: SubEntriesMode = sub?.sub_entries ?? user.sub_entries ?? 'both'

  const activeTargetObj: UserSubTarget | undefined = useMemo(() => {
    if (!targets.length) return undefined
    return targets.find((t) => t.name === selectedTarget) ?? targets[0]
  }, [targets, selectedTarget])

  const previewNodes = useMemo(() => previewQ.data?.nodes ?? [], [previewQ.data?.nodes])
  const includedCount = useMemo(
    () => previewNodes.filter((n) => n.included).length,
    [previewNodes],
  )
  const filteredCount = previewNodes.length - includedCount

  const visiblePreviewNodes = useMemo(() => {
    if (previewFilter === 'included') return previewNodes.filter((n) => n.included)
    if (previewFilter === 'filtered') return previewNodes.filter((n) => !n.included)
    return previewNodes
  }, [previewNodes, previewFilter])

  const handleSubEntriesChange = async (next: SubEntriesMode) => {
    if (next === subEntries) return
    try {
      await updateUserMut.mutateAsync({ sub_entries: next })
      toast.success(
        next === 'both'
          ? '已切换为「全部入口（直连 + 中转）」'
          : next === 'direct'
            ? '已切换为「仅直连入口」'
            : '已切换为「仅中转入口」',
      )
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '更新订阅入口模式失败')
    }
  }

  const openPreviewForTarget = (targetName: string) => {
    setPreviewTarget(targetName)
    setPreviewFilter('all')
    setActiveTab('preview')
  }

  const handleGenerateShortCode = async () => {
    try {
      await genShortCodeMut.mutateAsync()
      toast.success(sub?.short_code ? '已更换订阅短码，旧短链立即失效' : '已生成订阅短链接')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '生成短链失败')
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <div>
            <CardTitle>订阅分发与预览</CardTitle>
            <CardDescription>
              支持自动识别客户端 UA 或按目标格式拉取，可预览各客户端节点能力过滤结果与最近拉取记录
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="xs"
              onClick={() => {
                setPreviewTarget(activeTargetObj?.name || 'clash')
                setActiveTab(activeTab === 'preview' ? 'links' : 'preview')
              }}
            >
              <Eye />
              {activeTab === 'preview' ? '返回链接' : '订阅预览'}
            </Button>
            <Button variant="outline" size="xs" onClick={onRequestResetToken}>
              <RefreshCw />
              重置订阅链接
            </Button>
          </div>
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          {!user.enabled && (
            <div className="flex items-start gap-2.5 rounded-[8px] border border-warning/40 bg-warning-soft px-3.5 py-2.5 text-[12px] text-foreground">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
              <span>
                当前用户已停用，订阅链接将返回 <strong>404</strong>（不暴露用户状态）；重新启用后自动恢复拉取。
              </span>
            </div>
          )}

          {/* Card Tabs */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
            <SegmentedControl
              value={activeTab}
              onChange={(v) => setActiveTab(v)}
              items={[
                { value: 'links', label: '订阅链接' },
                { value: 'preview', label: '订阅预览' },
                { value: 'fetches', label: `拉取记录（${fetches.length}）` },
              ]}
            />
            {activeTab === 'links' && (
              <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
                <span className="hidden sm:inline">入口范围：</span>
                <SegmentedControl
                  value={subEntries}
                  onChange={(v) => void handleSubEntriesChange(v)}
                  items={[
                    { value: 'both', label: '直连 + 中转' },
                    { value: 'direct', label: '仅直连' },
                    { value: 'relay', label: '仅中转' },
                  ]}
                />
              </div>
            )}
          </div>

          {subQ.isLoading ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-14 w-full" />
              <Skeleton className="h-24 w-full" />
            </div>
          ) : subQ.isError || !sub ? (
            <ErrorState
              title="加载订阅信息失败"
              message={subQ.error instanceof Error ? subQ.error.message : '请稍后重试'}
              onRetry={() => void subQ.refetch()}
            />
          ) : activeTab === 'links' ? (
            <div className="flex flex-col gap-4">
              {/* Short Link (SEC1) */}
              <div className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/40 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 text-[13px] font-semibold text-foreground">
                    <Link2 className="size-4 text-primary" />
                    <span>订阅短链接（/s/短码）</span>
                    {sub.disable_long_link && (
                      <Badge variant="teal" className="text-[11px]">
                        主用（长链已关闭）
                      </Badge>
                    )}
                  </div>
                  <Button
                    variant="outline"
                    size="xs"
                    disabled={genShortCodeMut.isPending}
                    onClick={() => void handleGenerateShortCode()}
                  >
                    <RefreshCw className={genShortCodeMut.isPending ? 'animate-spin' : ''} />
                    {sub.short_url ? '更换短码' : '生成短链'}
                  </Button>
                </div>
                {sub.short_url ? (
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                    <div className="tabular-mono min-w-0 flex-1 overflow-x-auto rounded-[6px] border border-border bg-card px-3 py-2 text-[12px] text-foreground whitespace-nowrap">
                      {sub.short_url}
                    </div>
                    <div className="flex shrink-0 items-center justify-end gap-1.5">
                      <CopyButton value={sub.short_url} label="复制短链" />
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setQrModal({ title: '订阅短链二维码', url: sub.short_url })}
                      >
                        <QrCode className="size-3.5" />
                        二维码
                      </Button>
                    </div>
                  </div>
                ) : (
                  <p className="m-0 text-[12px] text-muted-foreground">
                    尚未生成短链接，点击右上角「生成短链」即可分配 8 位随机短码（与长链接并存）。
                  </p>
                )}
              </div>

              {/* Universal Subscription URL */}
              <div className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/40 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 text-[13px] font-semibold text-foreground">
                    <Link2 className="size-4 text-primary" />
                    <span>通用订阅链接（自动识别客户端）</span>
                  </div>
                  {sub.disable_long_link ? (
                    <Badge variant="warning" className="text-[11px]">
                      长链接已在安全设置中关闭
                    </Badge>
                  ) : (
                    <Badge variant="teal" className="text-[11px]">
                      推荐
                    </Badge>
                  )}
                </div>
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                  <div className="tabular-mono min-w-0 flex-1 overflow-x-auto rounded-[6px] border border-border bg-card px-3 py-2 text-[12px] text-foreground whitespace-nowrap">
                    {sub.url}
                  </div>
                  <div className="flex shrink-0 items-center justify-end gap-1.5">
                    <CopyButton value={sub.url} label="复制链接" />
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setQrModal({ title: '通用订阅二维码（自动识别）', url: sub.url })}
                    >
                      <QrCode className="size-3.5" />
                      二维码
                    </Button>
                  </div>
                </div>
                <p className="m-0 text-[11px] text-muted-foreground">
                  客户端拉取时主控会根据 User-Agent 自动选择最匹配的格式；如需强制指定格式，可在下方按客户端选择。
                </p>
              </div>

              {/* Per-client Target Selector */}
              <div className="flex flex-col gap-2.5 rounded-[10px] border border-border bg-card p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-[13px] font-semibold text-foreground">按客户端指定格式（target）</div>
                  <span className="text-[11px] text-muted-foreground">
                    虚线项暂未原生适配，拉取时自动回退通用 URI
                  </span>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {targets.map((t) => {
                    const active = activeTargetObj?.name === t.name
                    return (
                      <button
                        key={t.name}
                        type="button"
                        onClick={() => setSelectedTarget(t.name)}
                        className={cn(
                          'inline-flex cursor-pointer items-center gap-1.5 rounded-[7px] border px-2.5 py-1.5 text-[12px] transition-colors',
                          !t.implemented && 'border-dashed',
                          active
                            ? 'border-primary bg-primary-soft font-semibold text-primary-ink'
                            : 'border-border bg-background text-foreground-secondary hover:border-border-strong hover:bg-muted',
                        )}
                      >
                        <span>{t.display_name}</span>
                        {!t.implemented && (
                          <span className="text-[10px] text-muted-foreground">回退 URI</span>
                        )}
                      </button>
                    )
                  })}
                </div>

                {activeTargetObj && (
                  <div className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/40 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-foreground">
                          {activeTargetObj.display_name}
                        </span>
                        <Badge className="tabular-mono text-[11px]">
                          target={activeTargetObj.name}
                        </Badge>
                        {!activeTargetObj.implemented && (
                          <Badge variant="warning" className="text-[11px]">
                            回退为 URI
                          </Badge>
                        )}
                      </div>
                      <Button
                        variant="ghost"
                        size="xs"
                        className="text-primary-ink"
                        onClick={() => openPreviewForTarget(activeTargetObj.name)}
                      >
                        <Eye className="size-3.5" />
                        预览此客户端节点
                      </Button>
                    </div>
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                      <div className="tabular-mono min-w-0 flex-1 overflow-x-auto rounded-[6px] border border-border bg-card px-3 py-1.5 text-[12px] text-foreground whitespace-nowrap">
                        {activeTargetObj.url}
                      </div>
                      <div className="flex shrink-0 items-center justify-end gap-1.5">
                        <CopyButton value={activeTargetObj.url} label="复制" />
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() =>
                            setQrModal({
                              title: `${activeTargetObj.display_name} 订阅二维码`,
                              url: activeTargetObj.url,
                            })
                          }
                        >
                          <QrCode className="size-3.5" />
                          二维码
                        </Button>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Compact Sub Token */}
              <MaskedSecret label="订阅令牌（sub_token）" value={user.sub_token} />
            </div>
          ) : activeTab === 'preview' ? (
            <div className="flex flex-col gap-3.5">
              {/* Preview Target Selector */}
              <div className="flex flex-wrap gap-1.5">
                {targets.map((t) => {
                  const active = previewTarget === t.name
                  return (
                    <button
                      key={t.name}
                      type="button"
                      onClick={() => setPreviewTarget(t.name)}
                      className={cn(
                        'inline-flex cursor-pointer items-center gap-1.5 rounded-[7px] border px-2.5 py-1.5 text-[12px] transition-colors',
                        !t.implemented && 'border-dashed',
                        active
                          ? 'border-primary bg-primary-soft font-semibold text-primary-ink'
                          : 'border-border bg-background text-foreground-secondary hover:border-border-strong hover:bg-muted',
                      )}
                    >
                      <span>{t.display_name}</span>
                      {!t.implemented && (
                        <span className="text-[10px] text-muted-foreground">回退 URI</span>
                      )}
                    </button>
                  )
                })}
              </div>

              {previewQ.isLoading ? (
                <div className="flex flex-col gap-2">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-32 w-full" />
                </div>
              ) : previewQ.isError ? (
                <ErrorState
                  title="加载订阅预览失败"
                  message={previewQ.error instanceof Error ? previewQ.error.message : '请稍后重试'}
                  onRetry={() => void previewQ.refetch()}
                />
              ) : (
                <>
                  {previewQ.data?.fallback && (
                    <div className="flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2 text-[12px] text-primary-ink">
                      <Info className="mt-0.5 size-4 shrink-0" />
                      <span>
                        目标格式 <code className="tabular-mono font-semibold">{previewTarget}</code> 暂未原生实现，已自动回退为{' '}
                        <code className="tabular-mono font-semibold">{previewQ.data.fallback}</code> 格式输出。
                      </span>
                    </div>
                  )}

                  {/* Summary & Filter Controls */}
                  <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-[8px] border border-border bg-muted/40 px-3 py-2.5">
                    <div className="flex flex-wrap items-center gap-2 text-[12px]">
                      <span className="text-muted-foreground">
                        共展开 <strong className="tabular-mono text-foreground">{previewNodes.length}</strong> 个节点
                      </span>
                      <Badge variant="success" className="tabular-mono text-[11px]">
                        包含 {includedCount}
                      </Badge>
                      {filteredCount > 0 && (
                        <Badge variant="warning" className="tabular-mono text-[11px]">
                          过滤 {filteredCount}
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <SegmentedControl
                        value={previewFilter}
                        onChange={(v) => setPreviewFilter(v)}
                        items={[
                          { value: 'all', label: '全部' },
                          { value: 'included', label: `已包含 (${includedCount})` },
                          { value: 'filtered', label: `已过滤 (${filteredCount})` },
                        ]}
                      />
                      {previewQ.data?.content !== undefined && (
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => setShowRawContent((v) => !v)}
                        >
                          <Code2 className="size-3.5" />
                          {showRawContent ? '隐藏原始内容' : '查看原始内容'}
                        </Button>
                      )}
                    </div>
                  </div>

                  {/* Desktop Preview Table */}
                  <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>节点名称</TableHead>
                          <TableHead>入口</TableHead>
                          <TableHead>协议</TableHead>
                          <TableHead>状态</TableHead>
                          <TableHead>说明 / 过滤原因</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {visiblePreviewNodes.length === 0 ? (
                          <TableRow>
                            <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                              {previewNodes.length === 0
                                ? '该用户暂无可展开的启用节点（请检查节点/入站启用状态与用户授权）'
                                : '当前筛选条件下没有匹配节点'}
                            </TableCell>
                          </TableRow>
                        ) : (
                          visiblePreviewNodes.map((n, idx) => (
                            <TableRow
                              key={`${n.name}-${n.entry}-${idx}`}
                              className={!n.included ? 'bg-muted/30 opacity-80' : undefined}
                            >
                              <TableCell className="font-medium text-foreground">{n.name}</TableCell>
                              <TableCell className="whitespace-nowrap">
                                {n.entry === 'relay' ? (
                                  <Badge variant="info" className="text-[11px]">
                                    中转{n.relay_node ? ` · ${n.relay_node}` : ''}
                                  </Badge>
                                ) : (
                                  <Badge className="text-[11px]">直连</Badge>
                                )}
                              </TableCell>
                              <TableCell className="whitespace-nowrap">
                                <ProtocolBadge protocol={n.protocol} />
                              </TableCell>
                              <TableCell className="whitespace-nowrap">
                                {n.included ? (
                                  <span className="inline-flex items-center gap-1 text-[12px] font-medium text-success">
                                    <CheckCircle2 className="size-3.5" />
                                    已包含
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1 text-[12px] font-medium text-warning">
                                    <XCircle className="size-3.5" />
                                    已过滤
                                  </span>
                                )}
                              </TableCell>
                              <TableCell className="text-[12px] text-muted-foreground">
                                {n.reason || '—'}
                              </TableCell>
                            </TableRow>
                          ))
                        )}
                      </TableBody>
                    </Table>
                  </div>

                  {/* Mobile Preview Cards */}
                  <div className="flex flex-col gap-2 md:hidden">
                    {visiblePreviewNodes.length === 0 ? (
                      <div className="rounded-[8px] border border-border py-6 text-center text-[12px] text-muted-foreground">
                        {previewNodes.length === 0 ? '暂无可展开的启用节点' : '没有匹配的节点'}
                      </div>
                    ) : (
                      visiblePreviewNodes.map((n, idx) => (
                        <div
                          key={`${n.name}-${n.entry}-${idx}`}
                          className={cn(
                            'flex flex-col gap-1.5 rounded-[8px] border border-border p-3',
                            !n.included ? 'bg-muted/40 opacity-85' : 'bg-card',
                          )}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="text-[13px] font-semibold text-foreground">{n.name}</span>
                            {n.included ? (
                              <Badge variant="success" className="shrink-0 text-[10px]">
                                已包含
                              </Badge>
                            ) : (
                              <Badge variant="warning" className="shrink-0 text-[10px]">
                                已过滤
                              </Badge>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <ProtocolBadge protocol={n.protocol} />
                            {n.entry === 'relay' ? (
                              <Badge variant="info" className="text-[10px]">
                                中转{n.relay_node ? ` · ${n.relay_node}` : ''}
                              </Badge>
                            ) : (
                              <Badge className="text-[10px]">直连</Badge>
                            )}
                          </div>
                          {n.reason && (
                            <div className="text-[12px] text-muted-foreground">{n.reason}</div>
                          )}
                        </div>
                      ))
                    )}
                  </div>

                  {/* Raw Output Preview */}
                  {showRawContent && previewQ.data?.content !== undefined && (
                    <div className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/40 p-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[12px] font-semibold text-foreground">
                          实际输出内容（target={previewQ.data.target || previewTarget}）
                        </span>
                        <CopyButton value={previewQ.data.content} label="复制内容" />
                      </div>
                      <pre className="tabular-mono m-0 max-h-64 overflow-auto rounded-[6px] border border-border bg-card p-3 text-[11px] leading-relaxed text-foreground">
                        {previewQ.data.content || '（输出为空）'}
                      </pre>
                    </div>
                  )}
                </>
              )}
            </div>
          ) : (
            /* Tab 3: Recent Fetches (sub_fetches) */
            <div>
              {fetches.length === 0 ? (
                <div className="rounded-[8px] border border-dashed border-border bg-muted/30">
                  <EmptyState
                    className="py-8"
                    icon={<History />}
                    title="暂无拉取记录"
                    description="客户端使用订阅链接拉取配置后，此处将保留最近 20 次拉取的时间、来源 IP、目标格式与 User-Agent。"
                  />
                </div>
              ) : (
                <>
                  <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>拉取时间</TableHead>
                          <TableHead>来源 IP</TableHead>
                          <TableHead>输出格式</TableHead>
                          <TableHead>User-Agent</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {fetches.map((f) => (
                          <TableRow key={f.id}>
                            <TableCell className="whitespace-nowrap text-[12px]">
                              <div>{fmtTime(f.fetched_at, 'full')}</div>
                              <div className="text-[11px] text-muted-foreground">
                                {fmtTime(f.fetched_at, 'relative')}
                              </div>
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <IpWithGeo ip={f.ip} />
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <Badge className="tabular-mono text-[11px]">{f.target}</Badge>
                            </TableCell>
                            <TableCell
                              className="tabular-mono max-w-[320px] truncate text-[12px] text-muted-foreground"
                              title={f.user_agent}
                            >
                              {f.user_agent || '—'}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>

                  <div className="flex flex-col gap-2 md:hidden">
                    {fetches.map((f) => (
                      <div
                        key={f.id}
                        className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-card p-3 text-[12px]"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-foreground">
                            {fmtTime(f.fetched_at, 'full')}
                          </span>
                          <Badge className="tabular-mono text-[10px]">{f.target}</Badge>
                        </div>
                        <div>
                          <IpWithGeo ip={f.ip} />
                        </div>
                        <div className="tabular-mono truncate text-[11px] text-muted-foreground">
                          {f.user_agent || '—'}
                        </div>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* QR Code Dialog */}
      <Dialog
        open={Boolean(qrModal)}
        onOpenChange={(v) => {
          if (!v) setQrModal(null)
        }}
        title={qrModal?.title ?? '订阅二维码'}
        footer={
          <>
            {qrModal && <CopyButton value={qrModal.url} label="复制链接" />}
            <Button variant="outline" onClick={() => setQrModal(null)}>
              关闭
            </Button>
          </>
        }
      >
        {qrModal && (
          <div className="flex flex-col items-center gap-4 py-2">
            <SubQRCodeSvg value={qrModal.url} size={220} />
            <div className="tabular-mono w-full break-all rounded-[6px] border border-border bg-muted/50 px-3 py-2 text-center text-[11px] text-muted-foreground">
              {qrModal.url}
            </div>
            <p className="m-0 text-center text-[12px] text-muted-foreground">
              使用 Shadowrocket、Clash、sing-box、Surge 等客户端扫描二维码即可导入订阅。
            </p>
          </div>
        )}
      </Dialog>
    </>
  )
}
