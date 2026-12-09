import { useState } from 'react'
import { KeyRound, ShieldOff } from 'lucide-react'
import { toast } from 'sonner'
import { useUpdateUserPortal, type UserDetail } from '@/api/users'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

interface UserPortalConfigCardProps {
  user: UserDetail
}

export function UserPortalConfigCard({ user }: UserPortalConfigCardProps) {
  const updateMut = useUpdateUserPortal(user.id)
  const [password, setPassword] = useState('')

  const handleToggleLogin = async () => {
    try {
      await updateMut.mutateAsync({ login_enabled: !user.login_enabled })
      toast.success(!user.login_enabled ? '已开启用户门户登录' : '已关闭用户门户登录并注销其会话')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '更新门户登录开关失败')
    }
  }

  const handleSetPassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (password.length < 8) {
      toast.error('密码至少 8 位')
      return
    }
    try {
      await updateMut.mutateAsync({ password })
      setPassword('')
      toast.success('用户门户密码已更新，该用户现有门户会话已注销')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '设置密码失败')
    }
  }

  const handleResetTOTP = async () => {
    try {
      await updateMut.mutateAsync({ reset_totp: true })
      toast.success('已重置该用户的两步验证')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '重置两步验证失败')
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>用户门户登录</CardTitle>
            <CardDescription>
              允许该用户通过独立的用户门户查看套餐用量与获取订阅（不包含访问记录）
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {user.totp_enabled && <Badge variant="info">已开启 TOTP</Badge>}
            <Badge variant={user.has_password ? 'success' : 'default'}>
              {user.has_password ? '已设密码' : '未设密码'}
            </Badge>
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-3 rounded-[9px] border border-border bg-muted/30 px-3.5 py-2.5">
          <div className="min-w-0">
            <div className="text-[13px] font-semibold text-foreground">允许门户登录</div>
            <div className="text-[12px] text-muted-foreground">
              登录用户名为 <span className="tabular-mono font-medium">{user.name}</span>；开启前需先设置登录密码
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={user.login_enabled}
            aria-label="允许门户登录"
            disabled={updateMut.isPending}
            onClick={() => void handleToggleLogin()}
            className={cn(
              'relative inline-flex h-[22px] w-[38px] shrink-0 cursor-pointer items-center rounded-full transition-colors disabled:opacity-50',
              user.login_enabled ? 'bg-primary' : 'bg-border-strong',
            )}
          >
            <span
              className={cn(
                'inline-block size-4 rounded-full bg-white shadow transition-transform',
                user.login_enabled ? 'translate-x-[19px]' : 'translate-x-[3px]',
              )}
            />
          </button>
        </div>

        <form onSubmit={(e) => void handleSetPassword(e)} className="flex flex-col gap-2.5 sm:flex-row sm:items-end">
          <div className="flex flex-1 flex-col gap-1.5">
            <Label htmlFor="portal-user-password">
              {user.has_password ? '重置门户密码' : '设置门户密码'}
            </Label>
            <Input
              id="portal-user-password"
              type="password"
              autoComplete="new-password"
              placeholder="输入至少 8 位新密码"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          <Button type="submit" size="sm" disabled={updateMut.isPending || password.length < 8}>
            <KeyRound className="size-3.5" />
            {user.has_password ? '重置密码' : '设置密码'}
          </Button>
          {user.totp_enabled && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={updateMut.isPending}
              onClick={() => void handleResetTOTP()}
            >
              <ShieldOff className="size-3.5" />
              重置 TOTP
            </Button>
          )}
        </form>
      </CardContent>
    </Card>
  )
}
