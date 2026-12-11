import { useState } from 'react'
import { KeyRound, Shield, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  usePortalChangePassword,
  usePortalDeleteSession,
  usePortalRevokeOtherSessions,
  usePortalSessions,
  usePortalTOTPConfirm,
  usePortalTOTPDisable,
  usePortalTOTPSetup,
  type PortalUser,
} from '@/api/portal'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { QRCodeSvg } from '@/components/ui/qr-code'

export function PortalSecurityTab({ user }: { user: PortalUser }) {
  const sessionsQ = usePortalSessions(true)
  const changePwdMut = usePortalChangePassword()
  const delSessMut = usePortalDeleteSession()
  const revokeOthersMut = usePortalRevokeOtherSessions()
  const totpSetupMut = usePortalTOTPSetup()
  const totpConfirmMut = usePortalTOTPConfirm()
  const totpDisableMut = usePortalTOTPDisable()

  const [oldPwd, setOldPwd] = useState('')
  const [newPwd, setNewPwd] = useState('')
  const [confirmPwd, setConfirmPwd] = useState('')

  const [totpPwd, setTotpPwd] = useState('')
  const [totpSetupData, setTotpSetupData] = useState<{ secret: string; otpauth_uri: string } | null>(
    null,
  )
  const [totpCode, setTotpCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [disableCode, setDisableCode] = useState('')

  const handleChangePwd = async (e: React.FormEvent) => {
    e.preventDefault()
    if (newPwd.length < 8) {
      toast.error('新密码至少 8 位')
      return
    }
    if (newPwd !== confirmPwd) {
      toast.error('两次输入的新密码不一致')
      return
    }
    try {
      await changePwdMut.mutateAsync({ old_password: oldPwd, new_password: newPwd })
      setOldPwd('')
      setNewPwd('')
      setConfirmPwd('')
      toast.success('密码已修改，其他设备会话已注销')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '修改密码失败')
    }
  }

  const handleStartTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await totpSetupMut.mutateAsync(totpPwd)
      setTotpSetupData(res)
      setTotpPwd('')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '验证密码失败')
    }
  }

  const handleConfirmTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await totpConfirmMut.mutateAsync(totpCode.trim())
      setTotpSetupData(null)
      setTotpCode('')
      setRecoveryCodes(res.recovery_codes)
      toast.success('已开启两步验证，请妥善保存恢复码')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '验证码不正确')
    }
  }

  const handleDisableTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await totpDisableMut.mutateAsync({ password: totpPwd, code: disableCode.trim() })
      setTotpPwd('')
      setDisableCode('')
      toast.success('已关闭两步验证')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '关闭两步验证失败')
    }
  }

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <KeyRound className="size-4 text-muted-foreground" />
            <CardTitle>修改密码</CardTitle>
          </div>
          <CardDescription>修改密码后将自动注销其他设备的登录会话</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleChangePwd(e)} className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="p-old-pwd">当前密码</Label>
              <Input
                id="p-old-pwd"
                type="password"
                value={oldPwd}
                onChange={(e) => setOldPwd(e.target.value)}
                required
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="p-new-pwd">新密码（至少 8 位）</Label>
              <Input
                id="p-new-pwd"
                type="password"
                value={newPwd}
                onChange={(e) => setNewPwd(e.target.value)}
                required
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="p-confirm-pwd">确认新密码</Label>
              <Input
                id="p-confirm-pwd"
                type="password"
                value={confirmPwd}
                onChange={(e) => setConfirmPwd(e.target.value)}
                required
              />
            </div>
            <Button variant="default" type="submit" disabled={changePwdMut.isPending} className="self-start">
              更新密码
            </Button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="size-4 text-muted-foreground" />
              <CardTitle>两步验证（TOTP）</CardTitle>
            </div>
            <Badge variant={user.totp_enabled ? 'success' : 'default'}>
              {user.totp_enabled ? '已开启' : '未开启'}
            </Badge>
          </div>
          <CardDescription>可选开启验证器应用保护账号安全</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {recoveryCodes && (
            <div className="rounded-[8px] border border-warning-border bg-warning-soft p-3 text-[12px]">
              <div className="font-semibold">一次性恢复码（仅显示一次，请妥善保存）：</div>
              <div className="mt-2 grid grid-cols-2 gap-1 tabular-mono">
                {recoveryCodes.map((c) => (
                  <span key={c}>{c}</span>
                ))}
              </div>
            </div>
          )}

          {!user.totp_enabled && !totpSetupData && (
            <form onSubmit={(e) => void handleStartTOTP(e)} className="flex flex-col gap-2.5">
              <Label htmlFor="p-totp-pwd">输入当前密码以开启 TOTP</Label>
              <Input
                id="p-totp-pwd"
                type="password"
                value={totpPwd}
                onChange={(e) => setTotpPwd(e.target.value)}
                required
              />
              <Button variant="default" type="submit" size="sm" disabled={totpSetupMut.isPending} className="self-start">
                开始绑定
              </Button>
            </form>
          )}

          {!user.totp_enabled && totpSetupData && (
            <form onSubmit={(e) => void handleConfirmTOTP(e)} className="flex flex-col gap-3">
              <div className="flex justify-center">
                <QRCodeSvg value={totpSetupData.otpauth_uri} size={170} ariaLabel="两步验证二维码" />
              </div>
              <div className="text-[12px] text-muted-foreground">
                手动密钥：<code className="break-all tabular-mono">{totpSetupData.secret}</code>
              </div>
              <Input
                className="tabular-mono"
                placeholder="输入 6 位验证码"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                required
              />
              <div className="flex gap-2">
                <Button type="button" size="sm" variant="outline" onClick={() => setTotpSetupData(null)}>
                  取消
                </Button>
                <Button variant="default" type="submit" size="sm" disabled={totpConfirmMut.isPending}>
                  确认开启
                </Button>
              </div>
            </form>
          )}

          {user.totp_enabled && (
            <form onSubmit={(e) => void handleDisableTOTP(e)} className="flex flex-col gap-2.5">
              <Input
                type="password"
                placeholder="当前密码"
                value={totpPwd}
                onChange={(e) => setTotpPwd(e.target.value)}
                required
              />
              <Input
                className="tabular-mono"
                placeholder="6 位验证码或恢复码"
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                required
              />
              <Button
                type="submit"
                size="sm"
                variant="destructive"
                disabled={totpDisableMut.isPending}
                className="self-start"
              >
                关闭两步验证
              </Button>
            </form>
          )}
        </CardContent>
      </Card>

      <Card className="lg:col-span-2">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>登录会话管理</CardTitle>
              <CardDescription>查看并下线其他设备的登录会话</CardDescription>
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={revokeOthersMut.isPending}
              onClick={() =>
                void revokeOthersMut
                  .mutateAsync()
                  .then(() => toast.success('已注销其他设备的会话'))
                  .catch(() => toast.error('操作失败'))
              }
            >
              注销其他所有会话
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {sessionsQ.isLoading ? (
            <Skeleton className="h-20 w-full" />
          ) : (
            <div className="flex flex-col gap-2">
              {(sessionsQ.data?.sessions ?? []).map((s) => (
                <div
                  key={s.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border px-3 py-2 text-[12px]"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="tabular-mono font-medium">{s.ip || '未知 IP'}</span>
                      {s.current && <Badge variant="info">当前设备</Badge>}
                    </div>
                    <div className="truncate text-muted-foreground">
                      最近活跃：{fmtTime(s.last_seen_at)} · {s.user_agent || '未知客户端'}
                    </div>
                  </div>
                  {!s.current && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={delSessMut.isPending}
                      onClick={() =>
                        void delSessMut
                          .mutateAsync(s.id)
                          .then(() => toast.success('已注销该会话'))
                          .catch(() => toast.error('操作失败'))
                      }
                    >
                      <Trash2 className="size-3.5" />
                      下线
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
