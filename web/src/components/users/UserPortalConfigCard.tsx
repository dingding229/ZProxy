import { portalPasswordError } from '@/lib/portalPassword'
import { useState } from 'react'
import { KeyRound, ShieldOff } from 'lucide-react'
import { toast } from 'sonner'
import { useUpdateUserPortal, type UserDetail } from '@/api/users'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'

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
    const problem = portalPasswordError(password)
    if (problem) {
      toast.error(problem)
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
      <CardHeader className="flex-wrap gap-3">
        <div>
          <CardTitle>用户门户登录</CardTitle>
          <CardDescription>
            允许该用户通过独立的用户门户查看套餐用量与获取订阅（不包含访问记录）
          </CardDescription>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {user.totp_enabled && <Badge variant="info">已开启 TOTP</Badge>}
          <Badge variant={user.has_password ? 'success' : 'default'}>
            {user.has_password ? '已设密码' : '未设密码'}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/30 px-3.5 py-2.5">
          <div className="min-w-0">
            <div className="text-[13px] font-semibold text-foreground">允许门户登录</div>
            <div className="text-[12px] text-muted-foreground">
              登录用户名为 <span className="tabular-mono font-medium">{user.name}</span>；开启前需先设置登录密码
            </div>
          </div>
          <Switch
            checked={user.login_enabled}
            disabled={updateMut.isPending}
            onChange={() => void handleToggleLogin()}
            ariaLabel="允许门户登录"
          />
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
          <Button variant="default" type="submit" size="sm" disabled={updateMut.isPending || !password}>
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
