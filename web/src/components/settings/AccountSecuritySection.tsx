import { useMemo, useState, type FormEvent } from 'react'
import qrcode from 'qrcode-generator'
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { toast } from 'sonner'
import { copyText } from '@/lib/clipboard'
import {
  useLoginHistory,
  useMe,
  useTOTPDisable,
  useTOTPEnable,
  useTOTPRegenerateRecoveryCodes,
  useTOTPSetup,
  type LoginHistoryItem,
  type TOTPSetupResponse,
} from '@/api/auth'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { IpWithGeo } from '@/components/IpWithGeo'

const HISTORY_PAGE_SIZE = 15

function simplifyUserAgent(ua: string): string {
  const s = ua.trim()
  if (!s) return '未知设备'
  if (/curl\//i.test(s)) return 'curl'
  if (/go-http-client/i.test(s)) return 'Go HTTP Client'

  let os = ''
  if (/iphone|ipad|ipod/i.test(s)) os = 'iOS'
  else if (/android/i.test(s)) os = 'Android'
  else if (/mac os x|macintosh/i.test(s)) os = 'macOS'
  else if (/windows/i.test(s)) os = 'Windows'
  else if (/linux/i.test(s)) os = 'Linux'

  let browser = ''
  if (/edg\//i.test(s)) browser = 'Edge'
  else if (/chrome\//i.test(s) && !/chromium/i.test(s)) browser = 'Chrome'
  else if (/firefox\//i.test(s)) browser = 'Firefox'
  else if (/safari\//i.test(s) && !/chrome/i.test(s)) browser = 'Safari'

  if (os && browser) return `${os} · ${browser}`
  if (os || browser) return os || browser
  return s.length > 36 ? `${s.slice(0, 36)}…` : s
}

function formatHistoryReason(item: LoginHistoryItem): string {
  const r = item.reason
  if (item.action === 'auth.totp_enable') return '启用两步验证'
  if (item.action === 'auth.totp_disable') return '关闭两步验证'
  if (item.action === 'auth.totp_recovery_regenerate') return '重新生成恢复码'
  if (item.action === 'auth.password_change') return '修改管理员密码'

  switch (r) {
    case 'invalid_credentials':
      return '账号或密码错误'
    case 'invalid_totp':
      return '两步验证码或恢复码错误'
    case 'rate_limited':
      return '触发登录频率限制'
    case 'account_locked':
      return '账号临时锁定'
    case 'totp':
      return '动态验证码登录'
    case 'recovery_code':
      return item.recovery_codes_left !== undefined
        ? `恢复码登录（剩余 ${item.recovery_codes_left} 个）`
        : '恢复码登录'
    case '':
      return item.result === 'success' ? '密码登录' : '登录失败'
    default:
      return r
  }
}

function downloadRecoveryCodesTxt(codes: string[], username: string) {
  const content = [
    `ZProxy 管理员两步验证恢复码（账号：${username}）`,
    `生成时间：${fmtTime(Math.floor(Date.now() / 1000), 'full')}`,
    '每个恢复码仅可使用一次，请妥善离线保存：',
    '',
    ...codes,
    '',
  ].join('\n')
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `zproxy-recovery-codes-${username}.txt`
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

function QRCodeSvg({ value, size = 180 }: { value: string; size?: number }) {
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
      aria-label="两步验证二维码"
      className="block shrink-0 rounded-[8px] border border-border bg-white"
    >
      <rect x={0} y={0} width={vb} height={vb} fill="#ffffff" />
      {modules.map(({ r, c }) => (
        <rect key={`${r}-${c}`} x={c + quiet} y={r + quiet} width={1} height={1} fill="#101828" />
      ))}
    </svg>
  )
}

function RecoveryCodesPanel({
  codes,
  username,
  savedConfirmed,
  onSavedConfirmedChange,
}: {
  codes: string[]
  username: string
  savedConfirmed: boolean
  onSavedConfirmedChange: (checked: boolean) => void
}) {
  const handleCopyAll = async () => {
    const ok = await copyText(codes.join('\n'))
    if (ok) {
      toast.success('已复制全部 10 个恢复码')
    } else {
      toast.error('复制失败，请手动选中复制')
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start gap-2.5 rounded-[8px] border border-warning/40 bg-warning-soft px-3 py-2.5 text-[12px] leading-relaxed text-foreground">
        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
        <div>
          <strong>仅显示这一次！</strong>
          系统仅保存恢复码哈希，关闭本窗口后无法再次查看。请立即复制或下载并离线保管；当无法获取动态验证码时，每个恢复码可一次性登录使用。
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2 rounded-[8px] border border-border bg-muted p-3">
        {codes.map((c) => (
          <div
            key={c}
            className="tabular-mono rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-center text-[13px] font-semibold tracking-wider text-foreground"
          >
            {c}
          </div>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" size="sm" onClick={() => void handleCopyAll()}>
          <Copy className="size-3.5" />
          复制全部
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => downloadRecoveryCodesTxt(codes, username)}
        >
          <Download className="size-3.5" />
          下载 .txt
        </Button>
      </div>

      <label className="flex cursor-pointer items-center gap-2 rounded-[8px] border border-border bg-muted/60 px-3 py-2.5 text-[13px] font-medium text-foreground">
        <input
          type="checkbox"
          checked={savedConfirmed}
          onChange={(e) => onSavedConfirmedChange(e.target.checked)}
          className="size-4 accent-[var(--primary)]"
        />
        <span>我已安全保存这些恢复码</span>
      </label>
    </div>
  )
}

export function AccountSecuritySection() {
  const meQ = useMe(true)
  const totpEnabled = Boolean(meQ.data?.totp_enabled)
  const recoveryLeft = meQ.data?.recovery_codes_left ?? 0
  const username = meQ.data?.username ?? 'admin'

  const setupMut = useTOTPSetup()
  const enableMut = useTOTPEnable()
  const disableMut = useTOTPDisable()
  const regenMut = useTOTPRegenerateRecoveryCodes()

  // Enable dialog state
  const [enableOpen, setEnableOpen] = useState(false)
  const [setupData, setSetupData] = useState<TOTPSetupResponse | null>(null)
  const [enableCode, setEnableCode] = useState('')
  const [enableErr, setEnableErr] = useState('')
  const [setupExpired, setSetupExpired] = useState(false)
  const [generatedCodes, setGeneratedCodes] = useState<string[] | null>(null)
  const [savedChecked, setSavedChecked] = useState(false)

  // Disable dialog state
  const [disableOpen, setDisableOpen] = useState(false)
  const [disablePwd, setDisablePwd] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [disableErr, setDisableErr] = useState('')

  // Regenerate recovery codes dialog state
  const [regenOpen, setRegenOpen] = useState(false)
  const [regenPwd, setRegenPwd] = useState('')
  const [regenCode, setRegenCode] = useState('')
  const [regenErr, setRegenErr] = useState('')
  const [regenCodes, setRegenCodes] = useState<string[] | null>(null)
  const [regenSavedChecked, setRegenSavedChecked] = useState(false)

  // Login history pagination
  const [cursorStack, setCursorStack] = useState<number[]>([])
  const currentBeforeId = cursorStack[cursorStack.length - 1]
  const historyQ = useLoginHistory({ before_id: currentBeforeId, limit: HISTORY_PAGE_SIZE })
  const history = historyQ.data?.history ?? []
  const hasMoreHistory = history.length >= HISTORY_PAGE_SIZE

  const startEnableFlow = async () => {
    setEnableErr('')
    setSetupExpired(false)
    setEnableCode('')
    setGeneratedCodes(null)
    setSavedChecked(false)
    setEnableOpen(true)
    try {
      const res = await setupMut.mutateAsync()
      setSetupData(res)
    } catch (err) {
      setSetupData(null)
      setEnableErr(err instanceof ApiError ? err.message : '初始化两步验证失败')
    }
  }

  const handleConfirmEnable = async (e: FormEvent) => {
    e.preventDefault()
    const trimmed = enableCode.trim()
    if (!trimmed) {
      setEnableErr('请输入验证器 App 中显示的 6 位验证码')
      return
    }
    setEnableErr('')
    try {
      const res = await enableMut.mutateAsync(trimmed)
      setGeneratedCodes(res.recovery_codes)
      setSavedChecked(false)
      toast.success('两步验证已启用，请保存恢复码')
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'totp_setup_expired') {
          setSetupExpired(true)
          setEnableErr('配置密钥已过期（10 分钟有效），请重新生成密钥')
        } else if (err.code === 'invalid_totp') {
          setEnableErr('验证码不正确，请确认设备时间准确后重试')
        } else {
          setEnableErr(err.message)
        }
      } else {
        setEnableErr('启用两步验证失败')
      }
    }
  }

  const handleConfirmDisable = async (e: FormEvent) => {
    e.preventDefault()
    if (!disablePwd || !disableCode.trim()) {
      setDisableErr('请输入当前密码与验证码（或恢复码）')
      return
    }
    setDisableErr('')
    try {
      await disableMut.mutateAsync({ password: disablePwd, code: disableCode.trim() })
      toast.success('已关闭两步验证')
      setDisableOpen(false)
      setDisablePwd('')
      setDisableCode('')
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'invalid_password') setDisableErr('当前密码不正确')
        else if (err.code === 'password_too_long') setDisableErr('密码长度超过限制')
        else if (err.code === 'invalid_totp') setDisableErr('验证码或恢复码不正确')
        else if (err.code === 'account_locked') setDisableErr('账号已临时锁定，请稍后再试')
        else if (err.code === 'rate_limited' || err.status === 429) setDisableErr('操作过于频繁，请稍后再试')
        else setDisableErr(err.message)
      } else {
        setDisableErr('关闭两步验证失败')
      }
    }
  }

  const handleConfirmRegen = async (e: FormEvent) => {
    e.preventDefault()
    if (!regenPwd || !regenCode.trim()) {
      setRegenErr('请输入当前密码与验证码（或恢复码）')
      return
    }
    setRegenErr('')
    try {
      const res = await regenMut.mutateAsync({ password: regenPwd, code: regenCode.trim() })
      setRegenCodes(res.recovery_codes)
      setRegenSavedChecked(false)
      toast.success('已重新生成 10 个恢复码，旧恢复码已全部作废')
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'invalid_password') setRegenErr('当前密码不正确')
        else if (err.code === 'password_too_long') setRegenErr('密码长度超过限制')
        else if (err.code === 'invalid_totp') setRegenErr('验证码或恢复码不正确')
        else if (err.code === 'account_locked') setRegenErr('账号已临时锁定，请稍后再试')
        else if (err.code === 'rate_limited' || err.status === 429) setRegenErr('操作过于频繁，请稍后再试')
        else setRegenErr(err.message)
      } else {
        setRegenErr('重新生成恢复码失败')
      }
    }
  }

  return (
    <div className="flex flex-col gap-5">
      {/* TOTP Security Card */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>账户安全（两步验证）</CardTitle>
            <CardDescription>
              使用 TOTP 动态验证码（Google Authenticator / 1Password / Bitwarden 等）保护管理员登录与改密操作
            </CardDescription>
          </div>
          {totpEnabled ? (
            <Badge variant="success">
              <CheckCircle2 className="mr-1 size-3" />
              已启用
            </Badge>
          ) : (
            <Badge>未启用</Badge>
          )}
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          {totpEnabled && recoveryLeft < 3 && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-warning/40 bg-warning-soft px-3.5 py-2.5 text-[12px]">
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
                <div>
                  <strong>恢复码余量不足：</strong>
                  当前仅剩 <span className="tabular-mono font-semibold">{recoveryLeft}</span> 个可用恢复码，建议立即重新生成并离线保存。
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => {
                  setRegenPwd('')
                  setRegenCode('')
                  setRegenErr('')
                  setRegenCodes(null)
                  setRegenSavedChecked(false)
                  setRegenOpen(true)
                }}
              >
                重新生成恢复码
              </Button>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-4 rounded-[10px] border border-border bg-muted/40 p-4">
            <div className="flex items-start gap-3">
              {totpEnabled ? (
                <ShieldCheck className="mt-0.5 size-5 shrink-0 text-success" />
              ) : (
                <ShieldAlert className="mt-0.5 size-5 shrink-0 text-muted-foreground" />
              )}
              <div>
                <div className="text-[14px] font-semibold text-foreground">
                  {totpEnabled ? '两步验证已开启' : '尚未开启两步验证'}
                </div>
                <div className="mt-0.5 text-[12px] text-muted-foreground">
                  {totpEnabled
                    ? `登录与修改密码时需提供动态验证码；当前剩余可用恢复码 ${recoveryLeft} 个。`
                    : '开启后，登录控制平面和修改管理员密码除密码外还需输入 6 位动态验证码。'}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {totpEnabled ? (
                <>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setRegenPwd('')
                      setRegenCode('')
                      setRegenErr('')
                      setRegenCodes(null)
                      setRegenSavedChecked(false)
                      setRegenOpen(true)
                    }}
                  >
                    <KeyRound className="size-3.5" />
                    重新生成恢复码
                  </Button>
                  <Button
                    type="button"
                    variant="destructive-outline"
                    size="sm"
                    onClick={() => {
                      setDisablePwd('')
                      setDisableCode('')
                      setDisableErr('')
                      setDisableOpen(true)
                    }}
                  >
                    关闭两步验证
                  </Button>
                </>
              ) : (
                <Button type="button" size="sm" onClick={() => void startEnableFlow()}>
                  <ShieldCheck className="size-4" />
                  启用两步验证
                </Button>
              )}
            </div>
          </div>

          {/* Login History Table */}
          <div>
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="m-0 text-[13px] font-semibold text-foreground">登录与安全记录</h3>
                <p className="m-0 text-[12px] text-muted-foreground">
                  记录管理员登录成功/失败及两步验证变更事件
                </p>
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={cursorStack.length === 0}
                  onClick={() => setCursorStack((prev) => prev.slice(0, -1))}
                >
                  较新记录
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  disabled={!hasMoreHistory || history.length === 0}
                  onClick={() => {
                    const last = history[history.length - 1]
                    if (last) setCursorStack((prev) => [...prev, last.id])
                  }}
                >
                  更早记录 →
                </Button>
              </div>
            </div>

            {historyQ.isLoading ? (
              <div className="flex flex-col gap-2">
                <Skeleton className="h-9 w-full" />
                <Skeleton className="h-9 w-full" />
                <Skeleton className="h-9 w-full" />
              </div>
            ) : historyQ.isError ? (
              <ErrorState
                title="加载登录记录失败"
                message={historyQ.error instanceof Error ? historyQ.error.message : '请稍后重试'}
                onRetry={() => void historyQ.refetch()}
              />
            ) : (
              <>
                <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>时间</TableHead>
                        <TableHead>IP 地址</TableHead>
                        <TableHead>设备</TableHead>
                        <TableHead>结果</TableHead>
                        <TableHead>说明 / 原因</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {history.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                            暂无登录与安全记录
                          </TableCell>
                        </TableRow>
                      ) : (
                        history.map((item) => (
                          <TableRow key={item.id}>
                            <TableCell className="tabular-mono whitespace-nowrap text-muted-foreground">
                              {fmtTime(item.time, 'full')}
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              <IpWithGeo ip={item.ip} />
                            </TableCell>
                            <TableCell
                              className="max-w-[200px] truncate whitespace-nowrap"
                              title={item.user_agent || undefined}
                            >
                              {simplifyUserAgent(item.user_agent)}
                            </TableCell>
                            <TableCell className="whitespace-nowrap">
                              {item.result === 'failed' ? (
                                <Badge variant="destructive">失败</Badge>
                              ) : (
                                <Badge variant="success">成功</Badge>
                              )}
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-muted-foreground">
                              {formatHistoryReason(item)}
                            </TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </div>

                <div className="flex flex-col gap-2 md:hidden">
                  {history.length === 0 ? (
                    <div className="rounded-[8px] border border-border py-6 text-center text-[13px] text-muted-foreground">
                      暂无登录与安全记录
                    </div>
                  ) : (
                    history.map((item) => (
                      <div
                        key={item.id}
                        className="flex flex-col gap-1 rounded-[8px] border border-border bg-card p-3 text-[12px]"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <IpWithGeo ip={item.ip} className="font-medium" />
                          {item.result === 'failed' ? (
                            <Badge variant="destructive">失败</Badge>
                          ) : (
                            <Badge variant="success">成功</Badge>
                          )}
                        </div>
                        <div className="text-foreground-secondary">{formatHistoryReason(item)}</div>
                        <div className="tabular-mono flex items-center justify-between text-[11px] text-muted-foreground">
                          <span className="truncate">{simplifyUserAgent(item.user_agent)}</span>
                          <span className="shrink-0">{fmtTime(item.time, 'full')}</span>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </>
            )}
          </div>
        </CardContent>
      </Card>

      {/* Enable TOTP Dialog */}
      <Dialog
        open={enableOpen}
        onOpenChange={(v) => {
          if (!v && generatedCodes && !savedChecked) {
            toast.warning('请先勾选「我已安全保存这些恢复码」再关闭')
            return
          }
          setEnableOpen(v)
        }}
        title={generatedCodes ? '保存恢复码' : '启用两步验证'}
        description={
          generatedCodes
            ? '两步验证已开启，请立即妥善保存以下 10 个一次性恢复码'
            : '使用验证器 App 扫描二维码，然后输入显示的 6 位验证码完成绑定'
        }
        footer={
          generatedCodes ? (
            <Button
              type="button"
              disabled={!savedChecked}
              onClick={() => setEnableOpen(false)}
            >
              我已保存，完成
            </Button>
          ) : (
            <>
              <Button type="button" variant="outline" onClick={() => setEnableOpen(false)}>
                取消
              </Button>
              {setupExpired ? (
                <Button type="button" onClick={() => void startEnableFlow()} disabled={setupMut.isPending}>
                  <RefreshCw className="size-3.5" />
                  重新生成密钥
                </Button>
              ) : (
                <Button
                  type="submit"
                  form="totp-enable-form"
                  disabled={!setupData || enableMut.isPending}
                >
                  {enableMut.isPending ? '验证中...' : '验证并启用'}
                </Button>
              )}
            </>
          )
        }
      >
        {generatedCodes ? (
          <RecoveryCodesPanel
            codes={generatedCodes}
            username={username}
            savedConfirmed={savedChecked}
            onSavedConfirmedChange={setSavedChecked}
          />
        ) : setupMut.isPending ? (
          <div className="flex flex-col items-center gap-3 py-6">
            <Skeleton className="size-[180px]" />
            <Skeleton className="h-8 w-56" />
          </div>
        ) : setupData ? (
          <form id="totp-enable-form" onSubmit={handleConfirmEnable} className="flex flex-col gap-4">
            <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
              <QRCodeSvg value={setupData.otpauth_uri} size={172} />
              <div className="flex min-w-0 flex-1 flex-col gap-2.5">
                <div className="text-[12px] leading-relaxed text-muted-foreground">
                  打开验证器 App（如 Google Authenticator、1Password、Bitwarden）扫描左侧二维码；若无法扫码，可手动输入下方密钥：
                </div>
                <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-muted px-3 py-2">
                  <span className="tabular-mono truncate text-[12px] font-semibold text-foreground">
                    {setupData.secret}
                  </span>
                  <CopyButton value={setupData.secret} label="Base32 密钥" />
                </div>
                <div className="text-[11px] text-muted-foreground">
                  参数：SHA1 · 6 位 · 30 秒刷新（待确认密钥 10 分钟有效）
                </div>
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-enable-code">输入 6 位动态验证码</Label>
              <Input
                id="totp-enable-code"
                className="tabular-mono text-center text-[18px] tracking-[0.2em]"
                inputMode="numeric"
                maxLength={6}
                placeholder="000000"
                autoComplete="one-time-code"
                value={enableCode}
                onChange={(e) => setEnableCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              />
              {enableErr && <p className="m-0 text-[12px] text-destructive">{enableErr}</p>}
            </div>
          </form>
        ) : (
          <div className="py-4 text-center text-[13px] text-destructive">
            {enableErr || '无法获取两步验证密钥'}
          </div>
        )}
      </Dialog>

      {/* Disable TOTP Dialog */}
      <Dialog
        open={disableOpen}
        onOpenChange={setDisableOpen}
        title="关闭两步验证"
        description="关闭后登录将不再需要动态验证码，请输入当前密码和验证码确认"
        footer={
          <>
            <Button type="button" variant="outline" onClick={() => setDisableOpen(false)}>
              取消
            </Button>
            <Button
              type="submit"
              form="totp-disable-form"
              variant="destructive"
              disabled={disableMut.isPending}
            >
              {disableMut.isPending ? '关闭中...' : '确认关闭'}
            </Button>
          </>
        }
      >
        <form id="totp-disable-form" onSubmit={handleConfirmDisable} className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="totp-dis-pwd">当前管理员密码</Label>
            <Input
              id="totp-dis-pwd"
              type="password"
              autoComplete="current-password"
              value={disablePwd}
              onChange={(e) => setDisablePwd(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="totp-dis-code">6 位动态验证码或恢复码</Label>
            <Input
              id="totp-dis-code"
              className="tabular-mono"
              placeholder="000000 或 xxxx-xxxx"
              autoComplete="one-time-code"
              value={disableCode}
              onChange={(e) => setDisableCode(e.target.value)}
            />
          </div>
          {disableErr && <p className="m-0 text-[12px] text-destructive">{disableErr}</p>}
        </form>
      </Dialog>

      {/* Regenerate Recovery Codes Dialog */}
      <Dialog
        open={regenOpen}
        onOpenChange={(v) => {
          if (!v && regenCodes && !regenSavedChecked) {
            toast.warning('请先勾选「我已安全保存这些恢复码」再关闭')
            return
          }
          setRegenOpen(v)
        }}
        title={regenCodes ? '新的恢复码已生成' : '重新生成恢复码'}
        description={
          regenCodes
            ? '旧恢复码已全部作废，请保存以下 10 个新恢复码'
            : '重新生成后，之前保存的恢复码将立即作废'
        }
        footer={
          regenCodes ? (
            <Button
              type="button"
              disabled={!regenSavedChecked}
              onClick={() => setRegenOpen(false)}
            >
              我已保存，关闭
            </Button>
          ) : (
            <>
              <Button type="button" variant="outline" onClick={() => setRegenOpen(false)}>
                取消
              </Button>
              <Button type="submit" form="totp-regen-form" disabled={regenMut.isPending}>
                {regenMut.isPending ? '生成中...' : '确认重新生成'}
              </Button>
            </>
          )
        }
      >
        {regenCodes ? (
          <RecoveryCodesPanel
            codes={regenCodes}
            username={username}
            savedConfirmed={regenSavedChecked}
            onSavedConfirmedChange={setRegenSavedChecked}
          />
        ) : (
          <form id="totp-regen-form" onSubmit={handleConfirmRegen} className="flex flex-col gap-3.5">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-reg-pwd">当前管理员密码</Label>
              <Input
                id="totp-reg-pwd"
                type="password"
                autoComplete="current-password"
                value={regenPwd}
                onChange={(e) => setRegenPwd(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-reg-code">6 位动态验证码或恢复码</Label>
              <Input
                id="totp-reg-code"
                className="tabular-mono"
                placeholder="000000 或 xxxx-xxxx"
                autoComplete="one-time-code"
                value={regenCode}
                onChange={(e) => setRegenCode(e.target.value)}
              />
            </div>
            {regenErr && <p className="m-0 text-[12px] text-destructive">{regenErr}</p>}
          </form>
        )}
      </Dialog>
    </div>
  )
}
