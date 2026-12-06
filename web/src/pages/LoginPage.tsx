import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useNavigate } from '@tanstack/react-router'
import { z } from 'zod'
import { Moon, Sun } from 'lucide-react'
import { toast } from 'sonner'
import { useLogin } from '@/api/auth'
import { ApiError } from '@/api/http'
import { zodResolver } from '@/lib/form'
import { useTheme } from '@/lib/theme'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

const schema = z.object({
  username: z.string().trim().min(1, '请输入管理员账号'),
  password: z.string().min(1, '请输入密码'),
})

type FormValues = z.infer<typeof schema>

export function LoginPage() {
  const navigate = useNavigate()
  const { resolved, setTheme } = useTheme()
  const login = useLogin()
  const [serverError, setServerError] = useState('')

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: { username: 'admin', password: '' },
  })

  const onSubmit = async (values: FormValues) => {
    setServerError('')
    try {
      const res = await login.mutateAsync(values)
      toast.success(`欢迎回来，${res.user.username}`)
      void navigate({ to: '/', replace: true })
    } catch (err) {
      setServerError(err instanceof ApiError ? err.message : '登录失败，请检查账号密码')
    }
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
            <span className="tabular-mono inline-flex size-7 items-center justify-center rounded-[7px] bg-primary text-[12px] font-semibold text-primary-foreground">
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

        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em] text-foreground">登录控制平面</h1>
        <p className="mb-5 mt-1 text-[13px] text-muted-foreground">个人多节点代理管理系统</p>

        <form onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="username">管理员账号</Label>
            <Input id="username" autoComplete="username" {...register('username')} />
            {errors.username && <p className="text-[12px] text-destructive">{errors.username.message}</p>}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="password">密码</Label>
            <Input id="password" type="password" autoComplete="current-password" {...register('password')} />
            {errors.password && <p className="text-[12px] text-destructive">{errors.password.message}</p>}
          </div>
          {serverError && (
            <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
              {serverError}
            </div>
          )}
          <Button variant="default" type="submit" disabled={login.isPending} className="mt-1 h-[38px] w-full">
            {login.isPending ? '登录中...' : '登录'}
          </Button>
        </form>
      </div>
    </div>
  )
}
