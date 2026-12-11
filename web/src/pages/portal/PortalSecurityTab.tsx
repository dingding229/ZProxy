import { useState, type FormEvent } from 'react'
import { Check, Copy, LogOut, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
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
import { copyText } from '@/lib/clipboard'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { QRCodeSvg } from '@/components/ui/qr-code'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { parseUserAgent } from './portalUtils'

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
  const [pwdTotpCode, setPwdTotpCode] = useState('')
  const [pwdErr, setPwdErr] = useState('')

  const [totpPwd, setTotpPwd] = useState('')
  const [totpErr, setTotpErr] = useState('')
  const [totpSetupData, setTotpSetupData] = useState<{ secret: string; otpauth_uri: string } | null>(
    null,
  )
  const [totpCode, setTotpCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [codesCopied, setCodesCopied] = useState(false)
  const [secretCopied, setSecretCopied] = useState(false)

  const [disableOpen, setDisableOpen] = useState(false)
  const [disablePwd, setDisablePwd] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [disableErr, setDisableErr] = useState('')

  const handleChangePwd = async (e: FormEvent) => {
    e.preventDefault()
    setPwdErr('')
    if (newPwd.length < 8) {
      setPwdErr('新密码至少需要 8 位')
      return
    }
    if (newPwd !== confirmPwd) {
      setPwdErr('两次输入的新密码不一致')
      return
    }
    if (user.totp_enabled && !pwdTotpCode.trim()) {
      setPwdErr('请输入两步验证码或一次性恢复码')
      return
    }
    try {
      await changePwdMut.mutateAsync({
        old_password: oldPwd,
        new_password: newPwd,
        ...(user.totp_enabled ? { code: pwdTotpCode.trim() } : {}),
      })
      setOldPwd('')
      setNewPwd('')
      setConfirmPwd('')
      setPwdTotpCode('')
      toast.success('密码已保存，其他设备已退出登录')
    } catch (err) {
      const msg =
        err instanceof ApiError && (err.code === 'invalid_credentials' || err.code === 'invalid_password')
          ? '当前密码不正确'
          : err instanceof ApiError && err.code === 'invalid_totp'
            ? '两步验证码或恢复码不正确'
            : err instanceof Error
              ? err.message
              : '修改密码失败'
      setPwdErr(msg)
    }
  }

  const handleStartTOTP = async (e: FormEvent) => {
    e.preventDefault()
    setTotpErr('')
    try {
      const res = await totpSetupMut.mutateAsync(totpPwd)
      setTotpSetupData(res)
      setTotpPwd('')
    } catch (err) {
      setTotpErr(
        err instanceof ApiError && err.code === 'invalid_credentials'
          ? '当前密码不正确'
          : err instanceof Error
            ? err.message
            : '验证密码失败',
      )
    }
  }

  const handleConfirmTOTP = async (e: FormEvent) => {
    e.preventDefault()
    setTotpErr('')
    try {
      const res = await totpConfirmMut.mutateAsync(totpCode.trim())
      setTotpSetupData(null)
      setTotpCode('')
      setRecoveryCodes(res.recovery_codes)
      toast.success('已开启两步验证，请妥善保存恢复码')
    } catch (err) {
      setTotpErr(err instanceof Error ? err.message : '验证码不正确，请重试')
    }
  }

  const handleDisableTOTP = async (e: FormEvent) => {
    e.preventDefault()
    setDisableErr('')
    try {
      await totpDisableMut.mutateAsync({ password: disablePwd, code: disableCode.trim() })
      setDisablePwd('')
      setDisableCode('')
      setDisableOpen(false)
      toast.success('已关闭两步验证')
    } catch (err) {
      setDisableErr(err instanceof Error ? err.message : '关闭两步验证失败，请核对密码与验证码')
    }
  }

  const handleCopyRecoveryCodes = async () => {
    if (!recoveryCodes?.length) return
    const ok = await copyText(recoveryCodes.join('\n'))
    if (ok) {
      setCodesCopied(true)
      toast.success('已复制全部恢复码')
      window.setTimeout(() => setCodesCopied(false), 2000)
    }
  }

  const handleCopySecret = async () => {
    if (!totpSetupData?.secret) return
    const ok = await copyText(totpSetupData.secret)
    if (ok) {
      setSecretCopied(true)
      toast.success('已复制手动密钥')
      window.setTimeout(() => setSecretCopied(false), 2000)
    }
  }

  const sessions = sessionsQ.data?.sessions ?? []
  const otherSessionCount = sessions.filter((s) => !s.current).length

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">账号安全</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          修改登录密码、管理两步验证与已登录的浏览器会话
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Card 1: Change password */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle>修改登录密码</CardTitle>
              <CardDescription>修改密码后，其他已登录设备会自动退出</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <form onSubmit={(e) => void handleChangePwd(e)} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="p-old-pwd">当前密码</Label>
                <Input
                  id="p-old-pwd"
                  type="password"
                  autoComplete="current-password"
                  placeholder="输入正在使用的密码"
                  value={oldPwd}
                  onChange={(e) => setOldPwd(e.target.value)}
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="p-new-pwd">新密码</Label>
                <Input
                  id="p-new-pwd"
                  type="password"
                  autoComplete="new-password"
                  placeholder="至少 8 位"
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
                  autoComplete="new-password"
                  placeholder="再输入一次新密码"
                  value={confirmPwd}
                  onChange={(e) => setConfirmPwd(e.target.value)}
                  required
                />
              </div>
              {user.totp_enabled && (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="p-pwd-totp">两步验证码 / 恢复码</Label>
                  <Input
                    id="p-pwd-totp"
                    className="tabular-mono"
                    autoComplete="one-time-code"
                    placeholder="输入 6 位动态码或恢复码"
                    value={pwdTotpCode}
                    onChange={(e) => setPwdTotpCode(e.target.value)}
                    required
                  />
                </div>
              )}
              {pwdErr && (
                <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                  {pwdErr}
                </div>
              )}
              <div className="flex justify-end pt-1">
                <Button variant="default" size="sm" type="submit" disabled={changePwdMut.isPending}>
                  {changePwdMut.isPending ? '保存中…' : '保存'}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>

        {/* Card 2: Two-factor authentication */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle>两步验证</CardTitle>
              <CardDescription>登录后额外输入手机验证器的 6 位动态数字</CardDescription>
            </div>
            <Badge variant={user.totp_enabled ? 'success' : 'default'}>
              {user.totp_enabled ? '已开启' : '未开启'}
            </Badge>
          </CardHeader>
          <CardContent className="flex flex-col gap-3.5">
            {recoveryCodes && (
              <div className="flex flex-col gap-2.5 rounded-[8px] border border-warning-border bg-warning-soft p-3.5 text-[12px]">
                <div className="font-semibold text-warning">
                  一次性恢复码（仅显示一次，手机丢失时用于应急登录）：
                </div>
                <div className="grid grid-cols-2 gap-1.5 tabular-mono text-foreground">
                  {recoveryCodes.map((c) => (
                    <span
                      key={c}
                      className="rounded-[6px] border border-border bg-card px-2 py-1 text-center font-medium"
                    >
                      {c}
                    </span>
                  ))}
                </div>
                <div className="flex justify-end gap-2 pt-1">
                  <Button variant="outline" size="xs" onClick={() => void handleCopyRecoveryCodes()}>
                    {codesCopied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                    {codesCopied ? '已复制' : '复制全部'}
                  </Button>
                  <Button variant="default" size="xs" onClick={() => setRecoveryCodes(null)}>
                    我已保存
                  </Button>
                </div>
              </div>
            )}

            {!user.totp_enabled && !totpSetupData && (
              <form onSubmit={(e) => void handleStartTOTP(e)} className="flex flex-col gap-3">
                <p className="m-0 text-[13px] text-muted-foreground">
                  开启后即使密码泄露，他人也无法登录你的账号。支持 Google Authenticator、微软验证器与苹果密码。
                </p>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="p-totp-pwd">输入当前密码以开始开启</Label>
                  <Input
                    id="p-totp-pwd"
                    type="password"
                    autoComplete="current-password"
                    placeholder="请输入当前登录密码"
                    value={totpPwd}
                    onChange={(e) => setTotpPwd(e.target.value)}
                    required
                  />
                </div>
                {totpErr && (
                  <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                    {totpErr}
                  </div>
                )}
                <div className="flex justify-end pt-1">
                  <Button variant="default" size="sm" type="submit" disabled={totpSetupMut.isPending}>
                    {totpSetupMut.isPending ? '验证中…' : '开启两步验证'}
                  </Button>
                </div>
              </form>
            )}

            {!user.totp_enabled && totpSetupData && (
              <form onSubmit={(e) => void handleConfirmTOTP(e)} className="flex flex-col gap-3">
                <div className="flex justify-center">
                  <QRCodeSvg value={totpSetupData.otpauth_uri} size={172} ariaLabel="两步验证二维码" />
                </div>
                <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-muted/40 px-3 py-2 text-[12px]">
                  <span className="min-w-0 truncate text-muted-foreground">
                    手动密钥：<code className="tabular-mono font-medium text-foreground">{totpSetupData.secret}</code>
                  </span>
                  <Button type="button" variant="outline" size="xs" onClick={() => void handleCopySecret()}>
                    {secretCopied ? <Check className="size-3" /> : <Copy className="size-3" />}
                    {secretCopied ? '已复制' : '复制'}
                  </Button>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="p-totp-confirm-code">6 位验证码</Label>
                  <Input
                    id="p-totp-confirm-code"
                    className="tabular-mono"
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="输入验证器显示的 6 位数字"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    required
                  />
                </div>
                {totpErr && (
                  <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                    {totpErr}
                  </div>
                )}
                <div className="flex justify-end gap-2 pt-1">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setTotpSetupData(null)
                      setTotpCode('')
                      setTotpErr('')
                    }}
                  >
                    取消
                  </Button>
                  <Button variant="default" type="submit" size="sm" disabled={totpConfirmMut.isPending}>
                    {totpConfirmMut.isPending ? '开启中…' : '确认开启'}
                  </Button>
                </div>
              </form>
            )}

            {user.totp_enabled && (
              <div className="flex flex-col gap-3.5">
                <div className="flex items-center gap-2 rounded-[8px] border border-success-border bg-success-soft px-3.5 py-2.5 text-[13px] text-success">
                  <ShieldCheck className="size-4 shrink-0" />
                  <span>两步验证已开启，正在保护你的账号登录安全。</span>
                </div>
                <div className="flex justify-end">
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive-outline"
                    onClick={() => {
                      setDisablePwd('')
                      setDisableCode('')
                      setDisableErr('')
                      setDisableOpen(true)
                    }}
                  >
                    关闭两步验证
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Card 3: Active browser sessions */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>登录会话</CardTitle>
            <CardDescription>查看当前已登录的浏览器，可将不再使用的设备下线</CardDescription>
          </div>
          {otherSessionCount > 0 && (
            <Button
              size="sm"
              variant="destructive-outline"
              disabled={revokeOthersMut.isPending}
              onClick={() =>
                void revokeOthersMut
                  .mutateAsync()
                  .then(() => toast.success('已退出其他全部设备'))
                  .catch(() => toast.error('操作失败，请稍后重试'))
              }
            >
              退出其他全部
            </Button>
          )}
        </CardHeader>
        <CardContent className="p-0">
          {sessionsQ.isLoading ? (
            <div className="p-4 md:p-5">
              <Skeleton className="h-20 w-full" />
            </div>
          ) : sessions.length === 0 ? (
            <EmptyState compact title="暂无登录会话记录" />
          ) : (
            <>
              {/* Desktop Table */}
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[34%]">设备与浏览器</TableHead>
                      <TableHead className="w-[24%]">来源 IP</TableHead>
                      <TableHead className="w-[26%]">最近活跃</TableHead>
                      <TableHead className="w-[16%] text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {sessions.map((s) => (
                      <TableRow key={s.id}>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              title={s.user_agent || '未知客户端'}
                              className="font-medium text-foreground"
                            >
                              {parseUserAgent(s.user_agent)}
                            </span>
                            {s.current && <Badge variant="teal">当前设备</Badge>}
                          </div>
                        </TableCell>
                        <TableCell className="tabular-mono text-muted-foreground">
                          {s.ip || '未知 IP'}
                        </TableCell>
                        <TableCell className="text-muted-foreground">
                          {fmtTime(s.last_seen_at, 'relative')}
                        </TableCell>
                        <TableCell className="text-right">
                          {!s.current && (
                            <Button
                              size="xs"
                              variant="outline"
                              disabled={delSessMut.isPending}
                              onClick={() =>
                                void delSessMut
                                  .mutateAsync(s.id)
                                  .then(() => toast.success('已退出该设备'))
                                  .catch(() => toast.error('操作失败'))
                              }
                            >
                              <LogOut className="size-3" />
                              退出
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              {/* Mobile Cards */}
              <div className="flex flex-col gap-2.5 p-4 md:hidden">
                {sessions.map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/20 px-3.5 py-3"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          title={s.user_agent || '未知客户端'}
                          className="text-[13px] font-semibold text-foreground"
                        >
                          {parseUserAgent(s.user_agent)}
                        </span>
                        {s.current && <Badge variant="teal">当前设备</Badge>}
                      </div>
                      <div className="mt-0.5 tabular-mono text-[12px] text-muted-foreground">
                        {s.ip || '未知 IP'} · {fmtTime(s.last_seen_at, 'relative')}
                      </div>
                    </div>
                    {!s.current && (
                      <Button
                        size="xs"
                        variant="outline"
                        className="shrink-0"
                        disabled={delSessMut.isPending}
                        onClick={() =>
                          void delSessMut
                            .mutateAsync(s.id)
                            .then(() => toast.success('已退出该设备'))
                            .catch(() => toast.error('操作失败'))
                        }
                      >
                        退出
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Dialog
        open={disableOpen}
        onOpenChange={setDisableOpen}
        title="关闭两步验证"
        description="关闭后登录将不再需要动态验证码。请输入当前密码与验证码确认。"
        dirty={disablePwd.length > 0 || disableCode.length > 0}
        closeable={!totpDisableMut.isPending}
        footer={({ requestClose }) => (
          <>
            <Button
              type="button"
              variant="outline"
              disabled={totpDisableMut.isPending}
              onClick={requestClose}
            >
              取消
            </Button>
            <Button
              type="submit"
              form="p-disable-totp-form"
              variant="destructive"
              disabled={totpDisableMut.isPending}
            >
              {totpDisableMut.isPending ? '关闭中…' : '确认关闭'}
            </Button>
          </>
        )}
      >
        <form id="p-disable-totp-form" onSubmit={(e) => void handleDisableTOTP(e)} className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="p-disable-totp-pwd">当前密码</Label>
            <Input
              id="p-disable-totp-pwd"
              type="password"
              autoComplete="current-password"
              placeholder="请输入当前登录密码"
              value={disablePwd}
              onChange={(e) => setDisablePwd(e.target.value)}
              required
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="p-disable-totp-code">6 位验证码或恢复码</Label>
            <Input
              id="p-disable-totp-code"
              className="tabular-mono"
              placeholder="000000 或 xxxx-xxxx"
              value={disableCode}
              onChange={(e) => setDisableCode(e.target.value)}
              required
            />
          </div>
          {disableErr && (
            <div className="rounded-[6px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
              {disableErr}
            </div>
          )}
        </form>
      </Dialog>
    </div>
  )
}
