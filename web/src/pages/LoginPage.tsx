import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useForm } from 'react-hook-form'
import { useNavigate } from '@tanstack/react-router'
import { z } from 'zod'
import { ArrowLeft, KeyRound, Moon, ShieldCheck, Sun } from 'lucide-react'
import { toast } from 'sonner'
import { useLogin, useLoginTOTP, useSetupAdmin, useSetupStatus } from '@/api/auth'
import { ApiError } from '@/api/http'
import { zodResolver } from '@/lib/form'
import { useTheme } from '@/lib/theme'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

const loginSchema = z.object({
  username: z.string().trim().min(1, '请输入管理员账号'),
  password: z.string().min(1, '请输入密码'),
})

type LoginFormValues = z.infer<typeof loginSchema>

const setupSchema = z
  .object({
    setupKey: z.string().trim().min(1, '请输入注册 KEY'),
    username: z
      .string()
      .trim()
      .min(2, '用户名至少 2 个字符')
      .max(32, '用户名不能超过 32 个字符')
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,31}$/, '需以字母或数字开头，仅支持字母、数字、_、.、-'),
    password: z
      .string()
      .min(8, '密码至少需要 8 个字符')
      .refine((v) => new TextEncoder().encode(v).length <= 72, '密码长度不能超过 72 字节'),
    confirmPassword: z.string().min(1, '请再次输入密码'),
  })
  .refine((data) => data.password === data.confirmPassword, {
    path: ['confirmPassword'],
    message: '两次输入的密码不一致',
  })

type SetupFormValues = z.infer<typeof setupSchema>

export function LoginPage() {
  const navigate = useNavigate()
  const { resolved, setTheme } = useTheme()
  const setupStatus = useSetupStatus()
  const setupAdmin = useSetupAdmin()
  const login = useLogin()
  const loginTOTP = useLoginTOTP()

  const [serverError, setServerError] = useState('')
  const [challenge, setChallenge] = useState<string | null>(null)
  const [challengeExpired, setChallengeExpired] = useState(false)
  const totpSubmittingRef = useRef(false)
  const [useRecovery, setUseRecovery] = useState(false)
  const [code, setCode] = useState('')
  const codeInputRef = useRef<HTMLInputElement>(null)

  const loginForm = useForm<LoginFormValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: { username: 'admin', password: '' },
  })

  const setupForm = useForm<SetupFormValues>({
    resolver: zodResolver(setupSchema),
    defaultValues: { setupKey: '', username: 'admin', password: '', confirmPassword: '' },
  })

  const needsSetup = setupStatus.data?.needs_setup === true

  useEffect(() => {
    if (!challenge) return
    const timer = window.setTimeout(() => codeInputRef.current?.focus(), 20)
    return () => window.clearTimeout(timer)
  }, [challenge, useRecovery])

  const onSetupSubmit = async (values: SetupFormValues) => {
    setServerError('')
    try {
      const res = await setupAdmin.mutateAsync({
        setupKey: values.setupKey,
        username: values.username,
        password: values.password,
      })
      toast.success(`初始化成功，欢迎，${res.user.username}`)
      void navigate({ to: '/', replace: true })
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'invalid_setup_key') {
          setServerError('注册 KEY 无效，请核对主控启动日志中的最新 KEY')
        } else if (err.code === 'rate_limited' || err.status === 429) {
          setServerError('尝试失败次数过多，请稍后再试')
        } else if (err.code === 'not_found' || err.status === 404) {
          setServerError('管理员已完成初始化，请直接登录')
          void setupStatus.refetch()
        } else if (err.code === 'invalid_username') {
          setServerError('用户名格式不合法，需 2–32 位且以字母或数字开头')
        } else if (err.code === 'weak_password') {
          setServerError('密码至少需要 8 个字符')
        } else if (err.code === 'password_too_long') {
          setServerError('密码长度不能超过 72 字节')
        } else {
          setServerError(err.message)
        }
      } else {
        setServerError('初始化失败，请稍后重试')
      }
    }
  }

  const onLoginSubmit = async (values: LoginFormValues) => {
    setServerError('')
    setChallengeExpired(false)
    try {
      const res = await login.mutateAsync(values)
      if ('totp_required' in res && res.totp_required) {
        setChallenge(res.challenge)
        setUseRecovery(false)
        setCode('')
        return
      }
      toast.success(`欢迎回来，${res.user.username}`)
      void navigate({ to: '/', replace: true })
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'account_locked') {
          setServerError('登录失败次数过多，账号已临时锁定，请稍后再试')
        } else if (err.code === 'rate_limited' || err.status === 429) {
          setServerError('请求过于频繁，请稍后再试')
        } else if (err.code === 'password_too_long') {
          setServerError('密码长度超过限制')
        } else if (err.code === 'invalid_credentials') {
          setServerError('账号或密码不正确')
        } else {
          setServerError(err.message)
        }
      } else {
        setServerError('登录失败，请检查账号密码')
      }
    }
  }

  const submitTotpCode = async (rawCode: string) => {
    if (!challenge || totpSubmittingRef.current || loginTOTP.isPending) return
    const trimmed = rawCode.trim()
    if (!trimmed) {
      setServerError(useRecovery ? '请输入恢复码' : '请输入 6 位动态验证码')
      return
    }
    totpSubmittingRef.current = true
    setServerError('')
    try {
      const res = await loginTOTP.mutateAsync({ challenge, code: trimmed })
      toast.success(`欢迎回来，${res.user.username}`)
      void navigate({ to: '/', replace: true })
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'invalid_challenge') {
          setChallengeExpired(true)
          setServerError('两步验证会话已过期或尝试次数过多（5 分钟有效），请返回重新输入密码')
        } else if (err.code === 'invalid_totp') {
          setServerError(useRecovery ? '恢复码无效或已被使用' : '动态验证码不正确，请重试')
        } else if (err.code === 'account_locked') {
          setServerError('验证失败次数过多，账号已临时锁定，请稍后再试')
        } else if (err.code === 'rate_limited' || err.status === 429) {
          setServerError('请求过于频繁，请稍后再试')
        } else {
          setServerError(err.message)
        }
      } else {
        setServerError('两步验证失败，请重试')
      }
    } finally {
      totpSubmittingRef.current = false
    }
  }

  const handleTotpFormSubmit = (e: FormEvent) => {
    e.preventDefault()
    void submitTotpCode(code)
  }

  const handleResetToPassword = () => {
    setChallenge(null)
    setChallengeExpired(false)
    setUseRecovery(false)
    setCode('')
    setServerError('')
  }

  return (
    <div
      className="flex min-h-screen items-center justify-center bg-background p-4 sm:p-6"
      style={{
        backgroundImage: 'radial-gradient(circle at 20% 20%, var(--primary-soft), transparent 45%)',
      }}
    >
      <div className="w-full max-w-[400px] rounded-[14px] border border-border bg-card p-6 sm:p-8 shadow-[var(--shadow-popover)]">
        <div className="mb-6 flex items-center justify-between">
          <div className="inline-flex items-center gap-2.5 text-[15px] font-bold tracking-[-0.02em] text-foreground">
            <span className="tabular-mono inline-flex size-7 items-center justify-center rounded-[8px] bg-primary text-[12px] font-semibold text-primary-foreground">
              ZP
            </span>
            <span>ZProxy</span>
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

        {setupStatus.isLoading ? (
          <div className="py-10 text-center text-[13px] text-muted-foreground">正在检查系统状态…</div>
        ) : needsSetup ? (
          <>
            <div className="mb-1 flex items-center gap-2 text-primary-ink">
              <KeyRound className="size-5" />
              <h1 className="m-0 text-[20px] font-bold tracking-[-0.025em] text-foreground">
                初始化管理员
              </h1>
            </div>
            <p className="mb-5 mt-1 text-[13px] text-muted-foreground">
              首次启动尚未注册管理员，请通过主控启动日志（docker logs）获取一次性注册 KEY
            </p>

            <form onSubmit={setupForm.handleSubmit(onSetupSubmit)} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="setup-key">注册 KEY</Label>
                <Input
                  id="setup-key"
                  className="tabular-mono text-[13px]"
                  placeholder="XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX"
                  autoComplete="off"
                  spellCheck={false}
                  {...setupForm.register('setupKey')}
                />
                {setupForm.formState.errors.setupKey && (
                  <p className="text-[12px] text-destructive">
                    {setupForm.formState.errors.setupKey.message}
                  </p>
                )}
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="setup-username">管理员账号</Label>
                <Input
                  id="setup-username"
                  autoComplete="username"
                  {...setupForm.register('username')}
                />
                {setupForm.formState.errors.username && (
                  <p className="text-[12px] text-destructive">
                    {setupForm.formState.errors.username.message}
                  </p>
                )}
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="setup-password">密码</Label>
                <Input
                  id="setup-password"
                  type="password"
                  autoComplete="new-password"
                  placeholder="至少 8 个字符"
                  {...setupForm.register('password')}
                />
                {setupForm.formState.errors.password && (
                  <p className="text-[12px] text-destructive">
                    {setupForm.formState.errors.password.message}
                  </p>
                )}
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="setup-confirm-password">确认密码</Label>
                <Input
                  id="setup-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  placeholder="再次输入密码"
                  {...setupForm.register('confirmPassword')}
                />
                {setupForm.formState.errors.confirmPassword && (
                  <p className="text-[12px] text-destructive">
                    {setupForm.formState.errors.confirmPassword.message}
                  </p>
                )}
              </div>
              {serverError && (
                <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                  {serverError}
                </div>
              )}
              <Button
                variant="default"
                type="submit"
                disabled={setupAdmin.isPending}
                className="mt-1 h-[38px] w-full"
              >
                {setupAdmin.isPending ? '注册中…' : '完成注册并登录'}
              </Button>
            </form>
          </>
        ) : !challenge ? (
          <>
            <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em] text-foreground">登录控制平面</h1>
            <p className="mb-5 mt-1 text-[13px] text-muted-foreground">个人多服务器代理管理系统</p>

            <form onSubmit={loginForm.handleSubmit(onLoginSubmit)} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="username">管理员账号</Label>
                <Input id="username" autoComplete="username" {...loginForm.register('username')} />
                {loginForm.formState.errors.username && (
                  <p className="text-[12px] text-destructive">
                    {loginForm.formState.errors.username.message}
                  </p>
                )}
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="password">密码</Label>
                <Input
                  id="password"
                  type="password"
                  autoComplete="current-password"
                  {...loginForm.register('password')}
                />
                {loginForm.formState.errors.password && (
                  <p className="text-[12px] text-destructive">
                    {loginForm.formState.errors.password.message}
                  </p>
                )}
              </div>
              {serverError && (
                <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                  {serverError}
                </div>
              )}
              <Button variant="default" type="submit" disabled={login.isPending} className="mt-1 h-[38px] w-full">
                {login.isPending ? '登录中…' : '登录'}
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

            <form onSubmit={handleTotpFormSubmit} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="totp-code">{useRecovery ? '恢复码' : '6 位验证码'}</Label>
                <Input
                  ref={codeInputRef}
                  id="totp-code"
                  className="tabular-mono text-center text-[18px] tracking-[0.2em]"
                  inputMode={useRecovery ? 'text' : 'numeric'}
                  autoComplete="one-time-code"
                  maxLength={useRecovery ? 16 : 6}
                  placeholder={useRecovery ? 'xxxx-xxxx' : '000000'}
                  disabled={loginTOTP.isPending || challengeExpired}
                  value={code}
                  onChange={(e) => {
                    const val = useRecovery ? e.target.value : e.target.value.replace(/\D/g, '').slice(0, 6)
                    setCode(val)
                  }}
                  onPaste={(e) => {
                    if (useRecovery || challengeExpired || loginTOTP.isPending) return
                    const pasted = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6)
                    if (pasted.length === 6) {
                      e.preventDefault()
                      setCode(pasted)
                      void submitTotpCode(pasted)
                    }
                  }}
                />
              </div>

              {serverError && (
                <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                  {serverError}
                </div>
              )}

              {challengeExpired ? (
                <Button
                  type="button"
                  variant="default"
                  onClick={handleResetToPassword}
                  className="mt-1 h-[38px] w-full"
                >
                  返回重新输入密码
                </Button>
              ) : (
                <Button
                  variant="default"
                  type="submit"
                  disabled={loginTOTP.isPending}
                  className="mt-1 h-[38px] w-full"
                >
                  {loginTOTP.isPending ? '验证中…' : '验证并登录'}
                </Button>
              )}

              <div className="mt-1 flex items-center justify-between text-[12px]">
                <button
                  type="button"
                  onClick={handleResetToPassword}
                  className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground cursor-pointer"
                >
                  <ArrowLeft className="size-3.5" />
                  返回密码登录
                </button>
                {!challengeExpired && (
                  <button
                    type="button"
                    onClick={() => {
                      setUseRecovery((v) => !v)
                      setCode('')
                      setServerError('')
                    }}
                    className="text-primary-ink hover:underline cursor-pointer"
                  >
                    {useRecovery ? '改用动态验证码' : '使用恢复码'}
                  </button>
                )}
              </div>
            </form>
          </>
        )}
      </div>
    </div>
  )
}
