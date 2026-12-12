import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { LogOut } from 'lucide-react'
import { toast } from 'sonner'
import { useChangePassword, useMe } from '@/api/auth'
import { ApiError } from '@/api/http'
import {
  useRevokeOtherSessions,
  useRevokeSession,
  type SessionItem,
} from '@/api/sessions'
import { zodResolver } from '@/lib/form'
import { fmtTime } from '@/lib/format'
import { formatShortUA } from '@/lib/ua'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { passwordSchema, type PasswordFormValues } from './settingsFormSchema'

export function SettingsPasswordSessionsPanel({
  sessions,
  sessionsLoading,
  sessionsError,
  sessionsErrorObj,
  onRefetchSessions,
}: {
  sessions: SessionItem[]
  sessionsLoading: boolean
  sessionsError: boolean
  sessionsErrorObj: unknown
  onRefetchSessions: () => Promise<unknown>
}) {
  const [revokingSession, setRevokingSession] = useState<SessionItem | null>(null)
  const [revokeOthersOpen, setRevokeOthersOpen] = useState(false)

  const meQ = useMe(true)
  const totpEnabled = Boolean(meQ.data?.totp_enabled)
  const revokeSessionMut = useRevokeSession()
  const revokeOthersMut = useRevokeOtherSessions()
  const changePwd = useChangePassword()

  const pwdForm = useForm<PasswordFormValues>({
    resolver: zodResolver(passwordSchema),
    defaultValues: { old_password: '', new_password: '', confirm_password: '', code: '' },
  })
  const isPwdDirty = pwdForm.formState.isDirty
  useUnsavedGuard(isPwdDirty)

  const otherSessionCount = sessions.filter((s) => !s.current).length

  const onSubmitPassword = async (values: PasswordFormValues) => {
    if (totpEnabled && !values.code?.trim()) {
      pwdForm.setError('code', { message: '已启用两步验证，请输入验证码或恢复码' })
      return
    }
    try {
      await changePwd.mutateAsync({
        oldPassword: values.old_password,
        newPassword: values.new_password,
        code: totpEnabled ? values.code?.trim() : undefined,
      })
      toast.success('管理员密码已更新，其他设备的登录会话已注销')
      pwdForm.reset()
      void onRefetchSessions()
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'invalid_password') {
          pwdForm.setError('old_password', { message: '当前密码不正确' })
          return
        }
        if (err.code === 'weak_password') {
          pwdForm.setError('new_password', { message: '新密码至少 8 位' })
          return
        }
        if (err.code === 'password_too_long') {
          pwdForm.setError('new_password', { message: '密码长度超过限制' })
          return
        }
        if (err.code === 'invalid_totp') {
          pwdForm.setError('code', { message: '验证码或恢复码不正确' })
          return
        }
        if (err.code === 'account_locked') {
          toast.error('账号已临时锁定，请稍后再试')
          return
        }
        if (err.code === 'rate_limited' || err.status === 429) {
          toast.error('操作过于频繁，请稍后再试')
          return
        }
        toast.error(err.message)
      } else {
        toast.error('修改密码失败')
      }
    }
  }

  const handleConfirmRevokeOne = async () => {
    if (!revokingSession) return
    try {
      await revokeSessionMut.mutateAsync(revokingSession.id)
      toast.success('已注销该登录会话')
      setRevokingSession(null)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '注销会话失败')
    }
  }

  const handleConfirmRevokeOthers = async () => {
    try {
      await revokeOthersMut.mutateAsync()
      toast.success('已注销除当前设备外的所有会话')
      setRevokeOthersOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '批量注销会话失败')
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <div>
            <CardTitle className="flex flex-wrap items-center gap-2">
              <span>修改管理员密码</span>
              {isPwdDirty && <Badge variant="warning">有未保存修改</Badge>}
            </CardTitle>
            <CardDescription>修改成功后，除当前浏览器外的其他登录会话将自动失效</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <form
            onSubmit={pwdForm.handleSubmit(onSubmitPassword)}
            className="flex max-w-[420px] flex-col gap-3.5"
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="set-old-pwd">当前密码</Label>
              <Input
                id="set-old-pwd"
                type="password"
                autoComplete="current-password"
                {...pwdForm.register('old_password')}
              />
              {pwdForm.formState.errors.old_password && (
                <p className="text-[12px] text-destructive">
                  {pwdForm.formState.errors.old_password.message}
                </p>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="set-new-pwd">新密码（至少 8 位）</Label>
              <Input
                id="set-new-pwd"
                type="password"
                autoComplete="new-password"
                {...pwdForm.register('new_password')}
              />
              {pwdForm.formState.errors.new_password && (
                <p className="text-[12px] text-destructive">
                  {pwdForm.formState.errors.new_password.message}
                </p>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="set-confirm-pwd">确认新密码</Label>
              <Input
                id="set-confirm-pwd"
                type="password"
                autoComplete="new-password"
                {...pwdForm.register('confirm_password')}
              />
              {pwdForm.formState.errors.confirm_password && (
                <p className="text-[12px] text-destructive">
                  {pwdForm.formState.errors.confirm_password.message}
                </p>
              )}
            </div>

            {totpEnabled && (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="set-pwd-totp">两步验证码或恢复码</Label>
                <Input
                  id="set-pwd-totp"
                  inputMode="text"
                  autoComplete="one-time-code"
                  placeholder="6 位验证码或 XXXX-XXXX 恢复码"
                  className="tabular-mono"
                  {...pwdForm.register('code')}
                />
                {pwdForm.formState.errors.code && (
                  <p className="text-[12px] text-destructive">
                    {pwdForm.formState.errors.code.message}
                  </p>
                )}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-1">
              {isPwdDirty && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={changePwd.isPending}
                  onClick={() => pwdForm.reset()}
                >
                  撤销
                </Button>
              )}
              <Button
                type="submit"
                variant="default"
                size="sm"
                disabled={!isPwdDirty || changePwd.isPending}
              >
                {changePwd.isPending ? '保存中…' : '保存'}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>当前登录会话（{sessions.length}）</CardTitle>
            <CardDescription>查看并管理当前管理员的活跃登录会话</CardDescription>
          </div>
          {otherSessionCount > 0 && (
            <Button
              variant="destructive-outline"
              size="xs"
              onClick={() => setRevokeOthersOpen(true)}
            >
              <LogOut />
              注销其他所有会话
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {sessionsLoading ? (
            <div className="flex flex-col gap-2.5">
              {[0, 1].map((i) => (
                <Skeleton key={i} className="h-14 w-full" />
              ))}
            </div>
          ) : sessionsError ? (
            <ErrorState
              title="加载登录会话失败"
              message={sessionsErrorObj instanceof Error ? sessionsErrorObj.message : '请稍后重试'}
              onRetry={() => void onRefetchSessions()}
            />
          ) : sessions.length === 0 ? (
            <div className="py-6 text-center text-[13px] text-muted-foreground">暂无活跃会话</div>
          ) : (
            <div className="flex flex-col gap-2.5">
              {sessions.map((s) => (
                <div
                  key={s.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/30 px-3 py-2.5"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className="truncate text-[13px] font-semibold text-foreground"
                        title={s.user_agent || '未知客户端'}
                      >
                        {formatShortUA(s.user_agent)}
                      </span>
                      {s.current && <Badge variant="success">当前会话</Badge>}
                    </div>
                    <div className="tabular-mono mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-muted-foreground">
                      <span>IP {s.ip || '—'}</span>
                      <span>·</span>
                      <span>创建 {fmtTime(s.created_at, 'full')}</span>
                      <span>·</span>
                      <span>过期 {fmtTime(s.expires_at, 'full')}</span>
                    </div>
                  </div>
                  {!s.current && (
                    <Button
                      variant="destructive-outline"
                      size="xs"
                      onClick={() => setRevokingSession(s)}
                    >
                      下线
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={revokingSession !== null}
        onOpenChange={(v) => {
          if (!v) setRevokingSession(null)
        }}
        title="注销登录会话"
        description={
          revokingSession
            ? `会话（ID ${revokingSession.id}，IP ${revokingSession.ip || '未知'}）将立即失效，该设备需要重新登录。`
            : ''
        }
        confirmLabel="确认下线"
        destructive
        loading={revokeSessionMut.isPending}
        onConfirm={() => void handleConfirmRevokeOne()}
      />

      <ConfirmDialog
        open={revokeOthersOpen}
        onOpenChange={setRevokeOthersOpen}
        title="注销其他所有会话"
        description={`将立即注销除当前浏览器外的其余 ${otherSessionCount} 个活跃登录会话。`}
        confirmLabel="确认注销"
        destructive
        loading={revokeOthersMut.isPending}
        onConfirm={() => void handleConfirmRevokeOthers()}
      />
    </div>
  )
}
