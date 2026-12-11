import { useState } from 'react'
import { ShieldCheck } from 'lucide-react'
import { ApiError } from '@/api/http'
import { usePortalLogin, usePortalLoginTOTP } from '@/api/portal'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

interface PortalLoginPageProps {
  onSuccess: () => void
}

export function PortalLoginPage({ onSuccess }: PortalLoginPageProps) {
  const loginMut = usePortalLogin()
  const totpMut = usePortalLoginTOTP()

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [pendingToken, setPendingToken] = useState<string | null>(null)
  const [totpCode, setTotpCode] = useState('')
  const [errMsg, setErrMsg] = useState<string | null>(null)

  const mapError = (err: unknown): string => {
    if (err instanceof ApiError) {
      if (err.code === 'invalid_credentials') return '用户名或密码不正确，或未开启门户登录'
      if (err.code === 'account_locked') return '登录失败次数过多，账号已临时锁定，请稍后再试'
      if (err.code === 'rate_limited' || err.status === 429) return '请求过于频繁，请稍后再试'
      if (err.code === 'invalid_totp') return '验证码或恢复码不正确'
      if (err.code === 'invalid_pending_token') {
        setPendingToken(null)
        return '登录会话已过期，请重新输入用户名与密码'
      }
      return err.message
    }
    return '登录失败，请稍后重试'
  }

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrMsg(null)
    try {
      const res = await loginMut.mutateAsync({ username: username.trim(), password })
      if (res.totp_required && res.pending_token) {
        setPendingToken(res.pending_token)
        return
      }
      onSuccess()
    } catch (err) {
      setErrMsg(mapError(err))
    }
  }

  const handleTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!pendingToken) return
    setErrMsg(null)
    try {
      await totpMut.mutateAsync({ pending_token: pendingToken, code: totpCode.trim() })
      onSuccess()
    } catch (err) {
      setErrMsg(mapError(err))
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-background px-4 py-10">
      <Card className="w-full max-w-[400px]">
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldCheck className="size-5 text-primary" />
            <CardTitle>用户门户登录</CardTitle>
          </div>
          <CardDescription>
            {pendingToken ? '请输入两步验证码或一次性恢复码' : '使用管理员分配的用户名与密码登录'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {errMsg && (
            <div className="mb-3 rounded-[8px] border border-danger-border bg-danger-soft px-3 py-2 text-[12px] text-destructive">
              {errMsg}
            </div>
          )}

          {!pendingToken ? (
            <form onSubmit={(e) => void handleLogin(e)} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="portal-username">用户名</Label>
                <Input
                  id="portal-username"
                  autoComplete="username"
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
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
              <Button variant="default" type="submit" disabled={loginMut.isPending} className="mt-1 w-full">
                {loginMut.isPending ? '登录中…' : '登录'}
              </Button>
            </form>
          ) : (
            <form onSubmit={(e) => void handleTOTP(e)} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="portal-totp-code">两步验证码 / 恢复码</Label>
                <Input
                  id="portal-totp-code"
                  className="tabular-mono"
                  placeholder="6 位数字或恢复码"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  required
                />
              </div>
              <div className="flex gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    setPendingToken(null)
                    setTotpCode('')
                    setErrMsg(null)
                  }}
                >
                  返回
                </Button>
                <Button variant="default" type="submit" disabled={totpMut.isPending} className="flex-1">
                  {totpMut.isPending ? '验证中…' : '验证并登录'}
                </Button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
