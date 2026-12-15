import { useMemo, useState, type FormEvent } from 'react'
import { Check, Copy, Download, Eye, EyeOff, ListOrdered, QrCode, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { usePortalResetSubToken, usePortalSubscription } from '@/api/portal'
import { usePortalSubOrder } from '@/api/subOrder'
import { copyText, useCopyFeedback } from '@/lib/clipboard'
import { maskSecret } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { QRCodeSvg } from '@/components/ui/qr-code'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'
import {
  PORTAL_PLATFORMS,
  detectClientPlatform,
  mapPortalApiError,
  resolveSubUrlForClient,
  type ClientPlatformId,
} from './portalUtils'
import { SubOrderDialog } from './SubOrderDialog'

export function PortalSubscriptionTab() {
  const subQ = usePortalSubscription(true)
  const subOrderQ = usePortalSubOrder(true)
  const resetSubMut = usePortalResetSubToken()

  const initialPlatform = useMemo(() => detectClientPlatform(), [])
  const [platformId, setPlatformId] = useState<ClientPlatformId>(initialPlatform)
  const [clientId, setClientId] = useState<string>(() => {
    const plat = PORTAL_PLATFORMS.find((p) => p.id === initialPlatform) ?? PORTAL_PLATFORMS[0]
    return (plat.clients.find((c) => c.recommended) ?? plat.clients[0]).id
  })
  const [copied, setCopied] = useState(false)
  const [qrOpen, setQrOpen] = useState(false)
  const [orderOpen, setOrderOpen] = useState(false)
  const [resetOpen, setResetOpen] = useState(false)
  const [resetPwd, setResetPwd] = useState('')
  const [resetErr, setResetErr] = useState('')
  const [showSocksPass, setShowSocksPass] = useState(false)
  const socksUserCopy = useCopyFeedback(1800)
  const socksPassCopy = useCopyFeedback(1800)

  const activePlatform = useMemo(
    () => PORTAL_PLATFORMS.find((p) => p.id === platformId) ?? PORTAL_PLATFORMS[0],
    [platformId],
  )
  const activeClient = useMemo(
    () => activePlatform.clients.find((c) => c.id === clientId) ?? activePlatform.clients[0],
    [activePlatform, clientId],
  )

  const sub = subQ.data
  const activeSubUrl = useMemo(
    () => resolveSubUrlForClient(sub, activeClient),
    [sub, activeClient],
  )

  const handlePlatformChange = (nextId: ClientPlatformId) => {
    setPlatformId(nextId)
    const plat = PORTAL_PLATFORMS.find((p) => p.id === nextId) ?? PORTAL_PLATFORMS[0]
    setClientId((plat.clients.find((c) => c.recommended) ?? plat.clients[0]).id)
  }

  const handleCopy = async () => {
    if (!activeSubUrl) return
    const ok = await copyText(activeSubUrl)
    if (ok) {
      setCopied(true)
      toast.success('订阅链接已复制')
      window.setTimeout(() => setCopied(false), 2000)
    } else {
      toast.error('复制失败，请手动复制')
    }
  }

  const handleOneClick = () => {
    if (!activeSubUrl) return
    if (activeClient.buildSchemeUrl) {
      window.location.href = activeClient.buildSchemeUrl(activeSubUrl)
      toast.success(`正在打开 ${activeClient.name} 导入订阅`)
      return
    }
    void handleCopy()
  }

  const handleResetSub = async (e: FormEvent) => {
    e.preventDefault()
    if (!resetPwd) {
      setResetErr('请输入当前登录密码')
      return
    }
    setResetErr('')
    try {
      await resetSubMut.mutateAsync(resetPwd)
      setResetPwd('')
      setResetOpen(false)
      toast.success('已更换订阅链接，旧链接已立即失效')
    } catch (err) {
      setResetErr(mapPortalApiError(err, '更换失败，请检查密码后重试'))
    }
  }

  if (subQ.isLoading && !sub) {
    return (
      <div className="flex flex-col gap-5">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">订阅</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">正在加载订阅信息…</p>
        </div>
        <Card><CardContent><Skeleton className="h-56 w-full" /></CardContent></Card>
      </div>
    )
  }

  if (subQ.isError) {
    return (
      <div className="flex flex-col gap-5">
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">订阅</h1>
        <ErrorState
          title="暂时无法加载订阅信息"
          message={subQ.error instanceof Error ? subQ.error.message : '请稍后重试'}
          onRetry={() => void subQ.refetch()}
        />
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">订阅</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          已按当前设备自动选中 {activePlatform.label}，也可以手动切换其他设备
        </p>
      </div>

      {!sub ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState title="暂无可用订阅链接" description="请联系管理员检查您的账号是否已启用。" />
          </CardContent>
        </Card>
      ) : (
        <>
          <Card>
            <CardHeader>
              <div>
                <CardTitle>把订阅装进设备</CardTitle>
                <CardDescription>选好设备与软件后，点击一键导入或扫码即可完成配置</CardDescription>
              </div>
            </CardHeader>
            <CardContent className="flex flex-col gap-5">
              {/* Step 1: Device platform selector */}
              <div className="flex flex-col gap-2">
                <div className="text-[12px] font-medium text-muted-foreground">1. 选择设备</div>
                <SegmentedControl
                  value={platformId}
                  onChange={handlePlatformChange}
                  items={PORTAL_PLATFORMS.map((p) => ({ value: p.id, label: p.label }))}
                />
              </div>

              {/* Step 2: Recommended client cards */}
              <div className="flex flex-col gap-2">
                <div className="text-[12px] font-medium text-muted-foreground">2. 选择软件</div>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  {activePlatform.clients.map((client) => {
                    const selected = client.id === activeClient.id
                    return (
                      <button
                        key={client.id}
                        type="button"
                        aria-pressed={selected}
                        onClick={() => setClientId(client.id)}
                        className={cn(
                          'flex items-center justify-between gap-3 rounded-[8px] border p-3.5 text-left transition-colors cursor-pointer',
                          selected
                            ? 'border-primary bg-primary-soft/50'
                            : 'border-border bg-card hover:border-border-strong hover:bg-muted/40',
                        )}
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-[14px] font-semibold text-foreground">{client.name}</span>
                            {client.recommended && <Badge variant="teal">推荐</Badge>}
                          </div>
                          <div className="mt-0.5 text-[12px] text-muted-foreground">{client.desc}</div>
                        </div>
                        {selected && <Check className="size-4 shrink-0 text-primary" />}
                      </button>
                    )
                  })}
                </div>
              </div>

              {/* Step 3: Primary import action + QR + Copy */}
              <div className="flex flex-col gap-3">
                <div className="text-[12px] font-medium text-muted-foreground">3. 导入订阅</div>
                <div className="grid grid-cols-2 gap-2.5 sm:flex sm:items-center">
                  <Button
                    variant="default"
                    onClick={handleOneClick}
                    disabled={!activeSubUrl}
                    className="sm:min-w-[148px]"
                  >
                    {activeClient.buildSchemeUrl ? (
                      <>
                        <Download className="size-4" />
                        一键导入
                      </>
                    ) : copied ? (
                      <>
                        <Check className="size-4" />
                        已复制
                      </>
                    ) : (
                      <>
                        <Copy className="size-4" />
                        复制链接
                      </>
                    )}
                  </Button>
                  <Button
                    variant="outline"
                    onClick={() => setQrOpen(true)}
                    disabled={!activeSubUrl}
                    className="sm:min-w-[132px]"
                  >
                    <QrCode className="size-4" />
                    扫码导入
                  </Button>
                </div>

                <div className="flex items-center gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2">
                  <code className="min-w-0 flex-1 truncate tabular-mono text-[12px] text-foreground-secondary">
                    {activeSubUrl}
                  </code>
                  <Button variant="outline" size="sm" onClick={() => void handleCopy()}>
                    {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                    {copied ? '已复制' : '复制'}
                  </Button>
                </div>

                <ol className="m-0 flex list-decimal flex-col gap-1.5 rounded-[8px] border border-border bg-muted/20 py-3 pl-8 pr-4 text-[13px] text-muted-foreground">
                  {activeClient.steps.map((step, idx) => (
                    <li key={idx} className="leading-relaxed">
                      {step}
                    </li>
                  ))}
                </ol>
              </div>
            </CardContent>
          </Card>

          {/* Read-only Socks5 account card */}
          {sub.socks_user && (
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Socks5 账号</CardTitle>
                  <CardDescription>
                    用于你有权使用的所有 Socks5 节点，如需修改请联系管理员
                  </CardDescription>
                </div>
              </CardHeader>
              <CardContent className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="flex min-h-[54px] items-center justify-between gap-3 rounded-[6px] border border-border bg-muted px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] leading-4 text-muted-foreground">用户名</div>
                    <div className="tabular-mono mt-0.5 truncate text-[12px] leading-5 text-foreground" title={sub.socks_user}>
                      {sub.socks_user}
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    className="size-7 shrink-0"
                    onClick={() => void socksUserCopy.copy(sub.socks_user, 'Socks5 用户名')}
                    aria-label="复制 Socks5 用户名"
                    title="复制"
                  >
                    {socksUserCopy.copied ? (
                      <Check className="size-3.5 text-success" />
                    ) : (
                      <Copy className="size-3.5" />
                    )}
                  </Button>
                </div>

                <div className="flex min-h-[54px] items-center justify-between gap-3 rounded-[6px] border border-border bg-muted px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] leading-4 text-muted-foreground">密码</div>
                    <div
                      className="tabular-mono mt-0.5 truncate text-[12px] leading-5 text-foreground"
                      title={showSocksPass ? sub.socks_pass : '点击右侧按钮查看全文'}
                    >
                      {showSocksPass ? sub.socks_pass : maskSecret(sub.socks_pass)}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      className="size-7"
                      onClick={() => setShowSocksPass((v) => !v)}
                      aria-label={showSocksPass ? '隐藏 Socks5 密码' : '显示 Socks5 密码'}
                      title={showSocksPass ? '隐藏' : '显示'}
                    >
                      {showSocksPass ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      className="size-7"
                      onClick={() => void socksPassCopy.copy(sub.socks_pass, 'Socks5 密码')}
                      aria-label="复制 Socks5 密码"
                      title="复制"
                    >
                      {socksPassCopy.copied ? (
                        <Check className="size-3.5 text-success" />
                      ) : (
                        <Copy className="size-3.5" />
                      )}
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}

          {/* Node order customization card */}
          <Card>
            <CardContent className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-[14px] font-semibold text-foreground">
                  <span>订阅节点排序</span>
                  {subOrderQ.data?.customized && <Badge variant="teal">已自定义顺序</Badge>}
                </div>
                <p className="mb-0 mt-0.5 text-[12px] text-muted-foreground">
                  自由拖拽混排你的 ZProxy 节点与外部订阅节点（共 {subOrderQ.data?.items.length ?? 0} 个），订阅输出将严格按此顺序生效。
                </p>
              </div>
              <Button variant="outline" size="sm" onClick={() => setOrderOpen(true)}>
                <ListOrdered className="size-4" />
                节点排序
              </Button>
            </CardContent>
          </Card>

          {/* Quiet danger section at the bottom */}
          <Card>
            <CardContent className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="text-[14px] font-semibold text-foreground">更换订阅链接</div>
                <p className="mb-0 mt-0.5 text-[12px] text-muted-foreground">
                  链接泄露了才需要换；更换后旧链接会立刻失效，所有设备都需要重新导入。
                </p>
              </div>
              <Button
                variant="destructive-outline"
                size="sm"
                onClick={() => {
                  setResetPwd('')
                  setResetErr('')
                  setResetOpen(true)
                }}
              >
                <RefreshCw className="size-3.5" />
                更换订阅链接
              </Button>
            </CardContent>
          </Card>
        </>
      )}

      <Dialog
        open={qrOpen}
        onOpenChange={setQrOpen}
        title="扫码导入订阅"
        description={`当前为 ${activeClient.name} 对应链接，用手机代理软件扫一扫即可导入`}
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => void handleCopy()}>
              {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
              {copied ? '已复制' : '复制链接'}
            </Button>
            <Button variant="outline" size="sm" onClick={() => setQrOpen(false)}>
              关闭
            </Button>
          </>
        }
      >
        <div className="flex justify-center py-2">
          {activeSubUrl && <QRCodeSvg value={activeSubUrl} size={220} ariaLabel="订阅二维码" />}
        </div>
      </Dialog>

      <Dialog
        open={resetOpen}
        onOpenChange={setResetOpen}
        title="更换订阅链接"
        description="更换后旧链接会立刻失效，你所有的手机和电脑都需要重新导入新链接。请输入当前登录密码确认。"
        dirty={resetPwd.length > 0}
        closeable={!resetSubMut.isPending}
        footer={({ requestClose }) => (
          <>
            <Button
              type="button"
              variant="outline"
              disabled={resetSubMut.isPending}
              onClick={requestClose}
            >
              取消
            </Button>
            <Button
              type="submit"
              form="p-reset-sub-form"
              variant="destructive"
              disabled={resetSubMut.isPending}
            >
              {resetSubMut.isPending ? '更换中…' : '确认更换'}
            </Button>
          </>
        )}
      >
        <form id="p-reset-sub-form" onSubmit={(e) => void handleResetSub(e)} className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="p-reset-sub-pwd">当前密码</Label>
            <Input
              id="p-reset-sub-pwd"
              type="password"
              autoComplete="current-password"
              placeholder="请输入当前登录密码"
              value={resetPwd}
              onChange={(e) => setResetPwd(e.target.value)}
              required
            />
          </div>
          {resetErr && (
            <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
              {resetErr}
            </div>
          )}
        </form>
      </Dialog>
      <SubOrderDialog open={orderOpen} onOpenChange={setOrderOpen} />
    </div>
  )
}
