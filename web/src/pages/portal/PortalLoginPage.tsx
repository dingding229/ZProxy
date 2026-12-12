import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ArrowLeft, KeyRound, Moon, ShieldCheck, Sun } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import { usePortalLogin, usePortalLoginTOTP } from '@/api/portal'
import { useTheme } from '@/lib/theme'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

interface PortalLoginPageProps {
  onSuccess: () => void
}

export function PortalLoginPage({ onSuccess }: PortalLoginPageProps) {
  const { resolved, setTheme } = useTheme()
  const loginMut = usePortalLogin()
  const totpMut = usePortalLoginTOTP()

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [pendingToken, setPendingToken] = useState<string | null>(null)
  const [useRecovery, setUseRecovery] = useState(false)
  const [totpCode, setTotpCode] = useState('')
  const [errMsg, setErrMsg] = useState<string | null>(null)
  const codeInputRef = useRef<HTMLInputElement>(null)
  const totpSubmittingRef = useRef(false)

  useEffect(() => {
    if (!pendingToken) return
    const timer = window.setTimeout(() => codeInputRef.current?.focus(), 20)
    return () => window.clearTimeout(timer)
  }, [pendingToken, useRecovery])

  const mapError = (err: unknown): string => {
    if (err instanceof ApiError) {
      if (err.code === 'username_too_long') return '账号长度不能超过 128 个字符'
      if (err.code === 'invalid_credentials') return '账号或密码不正确，或未开启用户中心登录'
      if (err.code === 'account_locked') return '登录失败次数过多，账号已临时锁定，请稍后再试'
      if (err.code === 'rate_limited' || err.status === 429) return '请求过于频繁，请稍后再试'
      if (err.code === 'invalid_totp') return useRecovery ? '恢复码无效或已被使用' : '动态验证码不正确，请重试'
      if (err.code === 'invalid_pending_token') {
        setPendingToken(null)
        setTotpCode('')
        return '两步验证会话已过期，请返回重新输入账号与密码'
      }
      return err.requestId && !err.message.includes(err.requestId)
        ? `${err.message}（错误编号 ${err.requestId}）`
        : err.message
    }
    return '登录失败，请稍后重试'
  }

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault()
    const trimmedUser = username.trim()
    if (!trimmedUser || !password) {
      setErrMsg('请输入账号和密码')
      return
    }
    setErrMsg(null)
    try {
      const res = await loginMut.mutateAsync({ username: trimmedUser, password })
      if (res.totp_required && res.pending_token) {
        setPendingToken(res.pending_token)
        setUseRecovery(false)
        setTotpCode('')
        return
      }
      if (res.user?.name) {
        toast.success(`欢迎回来，${res.user.name}`)
      }
      onSuccess()
    } catch (err) {
      setErrMsg(mapError(err))
    }
  }

  const submitTotpCode = async (rawCode: string) => {
    if (!pendingToken || totpSubmittingRef.current || totpMut.isPending) return
    const trimmed = rawCode.trim()
    if (!trimmed) {
      setErrMsg(useRecovery ? '请输入一次性恢复码' : '请输入 6 位动态验证码')
      return
    }
    totpSubmittingRef.current = true
    setErrMsg(null)
    try {
      const res = await totpMut.mutateAsync({ pending_token: pendingToken, code: trimmed })
      if (res.user?.name) {
        toast.success(`欢迎回来，${res.user.name}`)
      }
      onSuccess()
    } catch (err) {
      setErrMsg(mapError(err))
    } finally {
      totpSubmittingRef.current = false
    }
  }

  const handleTOTP = (e: FormEvent) => {
    e.preventDefault()
    void submitTotpCode(totpCode)
  }

  const handleResetToPassword = () => {
    setPendingToken(null)
    setUseRecovery(false)
    setTotpCode('')
    setErrMsg(null)
  }

  return (
    <div
      className="flex min-h-screen items-center justify-center bg-background p-6"
      style={{
        backgroundImage: 'radial-gradient(circle at 20% 20%, var(--primary-soft), transparent 45%)',
      }}
    >
      <div className="w-full max-w-[400px] rounded-[14px] border border-border bg-card p-8 shadow-[var(--shadow-popover)]">
        <div className="mb-6 flex items-center justify-between">
          <div className="inline-flex items-center gap-2.5 text-[15px] font-bold tracking-[-0.02em] text-foreground">
            <span className="inline-flex size-7 items-center justify-center rounded-[8px] bg-primary text-primary-foreground">
              <KeyRound className="size-3.5" />
            </span>
            <span>用户中心</span>
          </div>
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={() => setTheme(resolved === 'dark' ? 'light' : 'dark')}
            aria-label="切换明暗"
          >
            {resolved === 'dark' ? <Sun /> : <Moon />}
          </Button>
        </div>

        {!pendingToken ? (
          <>
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em] text-foreground">登录用户中心</h1>
            <p className="mb-5 mt-1 text-[13px] text-muted-foreground">
              请使用管理员提供的账号和密码登录
            </p>

            <form onSubmit={(e) => void handleLogin(e)} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="portal-username">账号</Label>
                <Input
                  id="portal-username"
                  autoComplete="username"
                  maxLength={128}
                  placeholder="请输入账号"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="portal-password">密码</Label>
                <Input
                  id="portal-password"
                  type="password"
                  autoComplete="current-password"
                  placeholder="请输入密码"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
              {errMsg && (
                <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                  {errMsg}
                </div>
              )}
              <Button variant="default" type="submit" disabled={loginMut.isPending} className="mt-1 h-[38px] w-full">
                {loginMut.isPending ? '登录中…' : '登录'}
              </Button>
            </form>
          </>
        ) : (
          <>
            <div className="mb-1 flex items-center gap-2 text-primary-ink">
              <ShieldCheck className="size-5" />
              <h1 className="m-0 text-[20px] font-bold tracking-[-0.025em] text-foreground">
                两步验证
              </h1>
            </div>
            <p className="mb-5 mt-1 text-[13px] text-muted-foreground">
              {useRecovery
                ? '请输入您保存的一次性恢复码（格式 xxxx-xxxx）'
                : '请输入验证器 App 中显示的 6 位动态验证码'}
            </p>

            <form onSubmit={handleTOTP} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="portal-totp-code">{useRecovery ? '恢复码' : '6 位验证码'}</Label>
                <Input
                  ref={codeInputRef}
                  id="portal-totp-code"
                  className="tabular-mono text-center text-[18px] tracking-[0.2em]"
                  inputMode={useRecovery ? 'text' : 'numeric'}
                  autoComplete="one-time-code"
                  maxLength={useRecovery ? 16 : 6}
                  placeholder={useRecovery ? 'xxxx-xxxx' : '000000'}
                  disabled={totpMut.isPending}
                  value={totpCode}
                  onChange={(e) => {
                    const val = useRecovery ? e.target.value : e.target.value.replace(/\D/g, '').slice(0, 6)
                    setTotpCode(val)
                  }}
                  onPaste={(e) => {
                    if (useRecovery || totpMut.isPending) return
                    const pasted = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6)
                    if (pasted.length === 6) {
                      e.preventDefault()
                      setTotpCode(pasted)
                      void submitTotpCode(pasted)
                    }
                  }}
                />
              </div>

              {errMsg && (
                <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                  {errMsg}
                </div>
              )}

              <Button
                variant="default"
                type="submit"
                disabled={totpMut.isPending}
                className="mt-1 h-[38px] w-full"
              >
                {totpMut.isPending ? '验证中…' : '验证并登录'}
              </Button>

              <div className="mt-1 flex items-center justify-between text-[12px]">
                <button
                  type="button"
                  onClick={handleResetToPassword}
                  className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground cursor-pointer"
                >
                  <ArrowLeft className="size-3.5" />
                  返回重新登录
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUseRecovery((v) => !v)
                    setTotpCode('')
                    setErrMsg(null)
                  }}
                  className="text-primary-ink hover:underline cursor-pointer"
                >
                  {useRecovery ? '使用动态验证码' : '使用一次性恢复码'}
                </button>
              </div>
            </form>
          </>
        )}
      </div>
    </div>
  )
}
