import { useState, type FormEvent } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useLoginHistory,
  useMe,
  useTOTPDisable,
  useTOTPEnable,
  useTOTPRegenerateRecoveryCodes,
  useTOTPSetup,
  type TOTPSetupResponse,
} from '@/api/auth'
import { ApiError } from '@/api/http'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { AccountSecurityDialogs } from './AccountSecurityDialogs'
import { LoginHistoryPanel } from './AccountSecurityParts'

const HISTORY_PAGE_SIZE = 15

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
  const [setupPwd, setSetupPwd] = useState('')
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

  const startEnableFlow = () => {
    setEnableErr('')
    setSetupExpired(false)
    setSetupPwd('')
    setSetupData(null)
    setEnableCode('')
    setGeneratedCodes(null)
    setSavedChecked(false)
    setEnableOpen(true)
  }

  const handleRequestSetup = async (e: FormEvent) => {
    e.preventDefault()
    if (!setupPwd) {
      setEnableErr('请输入当前管理员密码')
      return
    }
    setEnableErr('')
    setSetupExpired(false)
    try {
      const res = await setupMut.mutateAsync(setupPwd)
      setSetupData(res)
      setSetupPwd('')
    } catch (err) {
      setSetupData(null)
      if (err instanceof ApiError && err.code === 'invalid_password') {
        setEnableErr('当前密码不正确')
      } else {
        setEnableErr(err instanceof ApiError ? err.message : '初始化两步验证失败')
      }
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
                <Button variant="default" type="button" size="sm" onClick={() => void startEnableFlow()}>
                  <ShieldCheck className="size-4" />
                  启用两步验证
                </Button>
              )}
            </div>
          </div>

          {/* Login History Table */}
          <LoginHistoryPanel
            history={history}
            isLoading={historyQ.isLoading}
            isError={historyQ.isError}
            error={historyQ.error}
            hasPrev={cursorStack.length > 0}
            hasMore={hasMoreHistory}
            onPrev={() => setCursorStack((prev) => prev.slice(0, -1))}
            onNext={() => {
              const last = history[history.length - 1]
              if (last) setCursorStack((prev) => [...prev, last.id])
            }}
            onRetry={() => void historyQ.refetch()}
          />
        </CardContent>
      </Card>

      <AccountSecurityDialogs
        username={username}
        enableOpen={enableOpen}
        onEnableOpenChange={setEnableOpen}
        setupPwd={setupPwd}
        onSetupPwdChange={setSetupPwd}
        onRequestSetup={handleRequestSetup}
        setupData={setupData}
        setupExpired={setupExpired}
        setupPending={setupMut.isPending}
        enableCode={enableCode}
        onEnableCodeChange={setEnableCode}
        enableErr={enableErr}
        enablePending={enableMut.isPending}
        generatedCodes={generatedCodes}
        savedChecked={savedChecked}
        onSavedCheckedChange={setSavedChecked}
        onRestartEnableFlow={() => void startEnableFlow()}
        onConfirmEnable={handleConfirmEnable}
        disableOpen={disableOpen}
        onDisableOpenChange={setDisableOpen}
        disablePwd={disablePwd}
        onDisablePwdChange={setDisablePwd}
        disableCode={disableCode}
        onDisableCodeChange={setDisableCode}
        disableErr={disableErr}
        disablePending={disableMut.isPending}
        onConfirmDisable={handleConfirmDisable}
        regenOpen={regenOpen}
        onRegenOpenChange={setRegenOpen}
        regenPwd={regenPwd}
        onRegenPwdChange={setRegenPwd}
        regenCode={regenCode}
        onRegenCodeChange={setRegenCode}
        regenErr={regenErr}
        regenPending={regenMut.isPending}
        regenCodes={regenCodes}
        regenSavedChecked={regenSavedChecked}
        onRegenSavedCheckedChange={setRegenSavedChecked}
        onConfirmRegen={handleConfirmRegen}
      />
    </div>
  )
}
