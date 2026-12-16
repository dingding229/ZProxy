import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  Eye,
  Link2,
  QrCode,
  RefreshCw,
} from 'lucide-react'
import { toast } from 'sonner'
import { useUserSubscription, type UserSubTarget } from '@/api/subscriptions'
import { useUserSubIPs, type SubIPsWindow } from '@/api/subLeak'
import { useUpdateUser } from '@/api/users'
import type { UserDetail } from '@/api/types'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { MaskedSecret } from '@/components/ui/masked-secret'
import { QRCodeSvg } from '@/components/ui/qr-code'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'
import { UserNodeLinksTab } from './UserNodeLinksTab'
import { UserSubFetchesTab, UserSubSourcesTab } from './UserSubHistoryTabs'
import { UserSubPreviewTab } from './UserSubPreviewTab'

type SubTab = 'links' | 'node-links' | 'preview' | 'sources' | 'fetches'
type PreviewFilter = 'all' | 'included' | 'filtered'
type SubEntriesMode = 'both' | 'direct' | 'relay'

export function UserSubscriptionCard({
  user,
  onRequestResetToken,
}: {
  user: UserDetail
  onRequestResetToken: () => void
}) {
  const [activeTab, setActiveTab] = useState<SubTab>('links')
  const [subIPWindow, setSubIPWindow] = useState<SubIPsWindow>('24h')
  const [selectedTarget, setSelectedTarget] = useState<string>('clash')
  const [previewTarget, setPreviewTarget] = useState<string>('clash')
  const [previewFilter, setPreviewFilter] = useState<PreviewFilter>('all')
  const [showRawContent, setShowRawContent] = useState(false)
  const [qrModal, setQrModal] = useState<{ title: string; url: string } | null>(null)

  const subQ = useUserSubscription(user.id)
  const subIPsQ = useUserSubIPs(user.id, subIPWindow)
  const previewQ = useUserSubscription(user.id, {
    preview: true,
    target: previewTarget,
    enabled: activeTab === 'preview',
  })
  const updateUserMut = useUpdateUser(user.id)

  const sub = subQ.data
  const subIPs = useMemo(() => subIPsQ.data?.items ?? [], [subIPsQ.data?.items])
  const subRisk = subIPsQ.data?.risk
  const isLeakWarn = subRisk?.risk === 'warn' || user.sub_risk === 'warn'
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

  return (
    <>
      <Card>
        <CardHeader>
          <div>
            <CardTitle className="flex flex-wrap items-center gap-2">
              <span>订阅分发与预览</span>
              {user.sub_order_customized && <Badge variant="teal">已自定义节点顺序</Badge>}
            </CardTitle>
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

          {isLeakWarn && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-warning/50 bg-warning-soft px-3.5 py-2.5 text-[12px] text-foreground">
              <div className="flex items-start gap-2.5 min-w-0">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
                <div className="min-w-0">
                  <div className="font-semibold">检测到订阅链接疑似泄露</div>
                  <div className="mt-0.5 text-muted-foreground">
                    {subRisk
                      ? `近 ${subRisk.window_hours} 小时内检测到 ${subRisk.distinct_ips} 个独立来源 IP（阈值 ${subRisk.ip_threshold}）、${subRisk.distinct_countries} 个国家/地区（阈值 ${subRisk.country_threshold}${subRisk.countries.length ? `：${subRisk.countries.join(', ')}` : ''}），已自动排除经服务器出口拉取。`
                      : '当前用户在统计窗口内的订阅拉取来源超过风险阈值。'}
                  </div>
                </div>
              </div>
              <Button variant="outline" size="xs" onClick={onRequestResetToken}>
                <RefreshCw />
                重置订阅链接
              </Button>
            </div>
          )}

          {/* Card Tabs */}
          <div className="flex min-w-0 flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
            <div className="min-w-0 max-w-full overflow-x-auto">
              <SegmentedControl
                value={activeTab}
                onChange={(v) => setActiveTab(v)}
                className="w-max"
                items={[
                  { value: 'links', label: '订阅链接' },
                  { value: 'node-links', label: '节点链接' },
                  { value: 'preview', label: '订阅预览' },
                  { value: 'sources', label: `拉取来源（${subIPs.length}）` },
                  { value: 'fetches', label: `拉取记录（${fetches.length}）` },
                ]}
              />
            </div>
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
              {/* Universal Subscription URL */}
              <div className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/40 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 text-[13px] font-semibold text-foreground">
                    <Link2 className="size-4 text-primary" />
                    <span>通用订阅链接（自动识别客户端）</span>
                  </div>
                  <Badge variant="teal" className="shrink-0 whitespace-nowrap text-[11px]">
                    推荐
                  </Badge>
                </div>
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                  <div className="tabular-mono min-w-0 flex-1 rounded-[6px] border border-border bg-card px-3 py-2 text-[12px] text-foreground break-all">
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
                          'inline-flex cursor-pointer items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[12px] transition-colors',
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
                      <div className="tabular-mono min-w-0 flex-1 rounded-[6px] border border-border bg-card px-3 py-1.5 text-[12px] text-foreground break-all">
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
          ) : activeTab === 'node-links' ? (
            <UserNodeLinksTab userId={user.id} onShowQR={(qr) => setQrModal(qr)} />
          ) : activeTab === 'preview' ? (
            <div className="flex flex-col gap-3">
              <div className="rounded-[8px] border border-border bg-muted/30 px-3 py-2 text-[12px] text-muted-foreground">
                管理端订阅预览仅包含 ZProxy 自身节点；外部节点仅在用户本人订阅中输出。
              </div>
              <UserSubPreviewTab
                targets={targets}
                previewTarget={previewTarget}
                onPreviewTargetChange={setPreviewTarget}
                previewFilter={previewFilter}
                onPreviewFilterChange={setPreviewFilter}
                showRawContent={showRawContent}
                onToggleRawContent={() => setShowRawContent((v) => !v)}
                isLoading={previewQ.isLoading}
                isError={previewQ.isError}
                error={previewQ.error}
                onRetry={() => void previewQ.refetch()}
                fallback={previewQ.data?.fallback}
                targetName={previewQ.data?.target}
                rawContent={previewQ.data?.content}
                previewNodes={previewNodes}
                visiblePreviewNodes={visiblePreviewNodes}
                includedCount={includedCount}
                filteredCount={filteredCount}
              />
            </div>
          ) : activeTab === 'sources' ? (
            <UserSubSourcesTab
              subIPWindow={subIPWindow}
              onWindowChange={setSubIPWindow}
              subIPs={subIPs}
              subRisk={subRisk}
              isLoading={subIPsQ.isLoading}
              isError={subIPsQ.isError}
              error={subIPsQ.error}
              onRetry={() => void subIPsQ.refetch()}
            />
          ) : (
            <UserSubFetchesTab fetches={fetches} />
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
            <QRCodeSvg value={qrModal.url} size={220} ariaLabel="订阅二维码" />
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
