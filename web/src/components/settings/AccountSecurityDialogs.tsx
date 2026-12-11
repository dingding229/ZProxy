import type { FormEvent } from 'react'
import { RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import type { TOTPSetupResponse } from '@/api/auth'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { QRCodeSvg } from '@/components/ui/qr-code'
import { Skeleton } from '@/components/ui/skeleton'
import { RecoveryCodesPanel } from './AccountSecurityParts'

export function AccountSecurityDialogs({
  username,
  enableOpen,
  onEnableOpenChange,
  setupPwd,
  onSetupPwdChange,
  onRequestSetup,
  setupData,
  setupExpired,
  setupPending,
  enableCode,
  onEnableCodeChange,
  enableErr,
  enablePending,
  generatedCodes,
  savedChecked,
  onSavedCheckedChange,
  onRestartEnableFlow,
  onConfirmEnable,
  disableOpen,
  onDisableOpenChange,
  disablePwd,
  onDisablePwdChange,
  disableCode,
  onDisableCodeChange,
  disableErr,
  disablePending,
  onConfirmDisable,
  regenOpen,
  onRegenOpenChange,
  regenPwd,
  onRegenPwdChange,
  regenCode,
  onRegenCodeChange,
  regenErr,
  regenPending,
  regenCodes,
  regenSavedChecked,
  onRegenSavedCheckedChange,
  onConfirmRegen,
}: {
  username: string
  enableOpen: boolean
  onEnableOpenChange: (v: boolean) => void
  setupPwd: string
  onSetupPwdChange: (v: string) => void
  onRequestSetup: (e: FormEvent) => void
  setupData: TOTPSetupResponse | null
  setupExpired: boolean
  setupPending: boolean
  enableCode: string
  onEnableCodeChange: (v: string) => void
  enableErr: string
  enablePending: boolean
  generatedCodes: string[] | null
  savedChecked: boolean
  onSavedCheckedChange: (v: boolean) => void
  onRestartEnableFlow: () => void
  onConfirmEnable: (e: FormEvent) => void
  disableOpen: boolean
  onDisableOpenChange: (v: boolean) => void
  disablePwd: string
  onDisablePwdChange: (v: string) => void
  disableCode: string
  onDisableCodeChange: (v: string) => void
  disableErr: string
  disablePending: boolean
  onConfirmDisable: (e: FormEvent) => void
  regenOpen: boolean
  onRegenOpenChange: (v: boolean) => void
  regenPwd: string
  onRegenPwdChange: (v: string) => void
  regenCode: string
  onRegenCodeChange: (v: string) => void
  regenErr: string
  regenPending: boolean
  regenCodes: string[] | null
  regenSavedChecked: boolean
  onRegenSavedCheckedChange: (v: boolean) => void
  onConfirmRegen: (e: FormEvent) => void
}) {
  return (
    <>
      {/* Enable TOTP Dialog */}
      <Dialog
        open={enableOpen}
        onOpenChange={(v) => {
          if (!v && generatedCodes && !savedChecked) {
            toast.warning('请先勾选「我已安全保存这些恢复码」再关闭')
            return
          }
          onEnableOpenChange(v)
        }}
        dirty={!generatedCodes && Boolean(setupPwd || enableCode.trim())}
        closeable={!enablePending}
        title={generatedCodes ? '保存恢复码' : '启用两步验证'}
        description={
          generatedCodes
            ? '两步验证已开启，请立即妥善保存以下 10 个一次性恢复码'
            : '使用验证器 App 扫描二维码，然后输入显示的 6 位验证码完成绑定'
        }
        footer={({ requestClose }) =>
          generatedCodes ? (
            <Button
              variant="default"
              type="button"
              disabled={!savedChecked}
              onClick={() => onEnableOpenChange(false)}
            >
              我已保存，完成
            </Button>
          ) : (
            <>
              <Button type="button" variant="outline" onClick={requestClose} disabled={enablePending}>
                取消
              </Button>
              {setupExpired ? (
                <Button variant="outline" type="button" onClick={onRestartEnableFlow} disabled={setupPending}>
                  <RefreshCw className="size-3.5" />
                  重新验证并生成密钥
                </Button>
              ) : !setupData ? (
                <Button
                  variant="default"
                  type="submit"
                  form="totp-setup-pwd-form"
                  disabled={!setupPwd || setupPending}
                >
                  {setupPending ? '验证中…' : '下一步'}
                </Button>
              ) : (
                <Button
                  variant="default"
                  type="submit"
                  form="totp-enable-form"
                  disabled={!setupData || enablePending}
                >
                  {enablePending ? '验证中…' : '验证并启用'}
                </Button>
              )}
            </>
          )
        }
      >
        {generatedCodes ? (
          <RecoveryCodesPanel
            codes={generatedCodes}
            username={username}
            savedConfirmed={savedChecked}
            onSavedConfirmedChange={onSavedCheckedChange}
          />
        ) : setupPending ? (
          <div className="flex flex-col items-center gap-3 py-6">
            <Skeleton className="size-[180px]" />
            <Skeleton className="h-8 w-56" />
          </div>
        ) : setupData ? (
          <form id="totp-enable-form" onSubmit={onConfirmEnable} className="flex flex-col gap-4">
            <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
              <QRCodeSvg value={setupData.otpauth_uri} size={172} />
              <div className="flex min-w-0 flex-1 flex-col gap-2.5">
                <div className="text-[12px] leading-relaxed text-muted-foreground">
                  打开验证器 App（如 Google Authenticator、1Password、Bitwarden）扫描左侧二维码；若无法扫码，可手动输入下方密钥：
                </div>
                <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border bg-muted px-3 py-2">
                  <span className="tabular-mono truncate text-[12px] font-semibold text-foreground">
                    {setupData.secret}
                  </span>
                  <CopyButton value={setupData.secret} label="Base32 密钥" />
                </div>
                <div className="text-[11px] text-muted-foreground">
                  参数：SHA1 · 6 位 · 30 秒刷新（待确认密钥 10 分钟有效）
                </div>
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-enable-code">输入 6 位动态验证码</Label>
              <Input
                id="totp-enable-code"
                className="tabular-mono text-center text-[18px] tracking-[0.2em]"
                inputMode="numeric"
                maxLength={6}
                placeholder="000000"
                autoComplete="one-time-code"
                value={enableCode}
                onChange={(e) => onEnableCodeChange(e.target.value.replace(/\D/g, '').slice(0, 6))}
              />
              {enableErr && <p className="m-0 text-[12px] text-destructive">{enableErr}</p>}
            </div>
          </form>
        ) : (
          <form id="totp-setup-pwd-form" onSubmit={onRequestSetup} className="flex flex-col gap-3">
            <div className="text-[12px] leading-relaxed text-muted-foreground">
              为确保账户安全，初始化两步验证密钥前请先验证当前管理员密码。
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-setup-pwd">当前密码</Label>
              <Input
                id="totp-setup-pwd"
                type="password"
                autoComplete="current-password"
                placeholder="输入当前管理员密码"
                value={setupPwd}
                onChange={(e) => onSetupPwdChange(e.target.value)}
                required
              />
            </div>
            {enableErr && <p className="m-0 text-[12px] text-destructive">{enableErr}</p>}
          </form>
        )}
      </Dialog>

      {/* Disable TOTP Dialog */}
      <Dialog
        open={disableOpen}
        onOpenChange={onDisableOpenChange}
        title="关闭两步验证"
        dirty={Boolean(disablePwd.trim() || disableCode.trim())}
        closeable={!disablePending}
        description="关闭后登录将不再需要动态验证码，请输入当前密码和验证码确认"
        footer={({ requestClose }) => (
          <>
            <Button type="button" variant="outline" onClick={requestClose} disabled={disablePending}>
              取消
            </Button>
            <Button
              type="submit"
              form="totp-disable-form"
              variant="destructive"
              disabled={disablePending}
            >
              {disablePending ? '关闭中…' : '确认关闭'}
            </Button>
          </>
        )}
      >
        <form id="totp-disable-form" onSubmit={onConfirmDisable} className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="totp-dis-pwd">当前管理员密码</Label>
            <Input
              id="totp-dis-pwd"
              type="password"
              autoComplete="current-password"
              value={disablePwd}
              onChange={(e) => onDisablePwdChange(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="totp-dis-code">6 位动态验证码或恢复码</Label>
            <Input
              id="totp-dis-code"
              className="tabular-mono"
              placeholder="000000 或 xxxx-xxxx"
              autoComplete="one-time-code"
              value={disableCode}
              onChange={(e) => onDisableCodeChange(e.target.value)}
            />
          </div>
          {disableErr && <p className="m-0 text-[12px] text-destructive">{disableErr}</p>}
        </form>
      </Dialog>

      {/* Regenerate Recovery Codes Dialog */}
      <Dialog
        open={regenOpen}
        onOpenChange={(v) => {
          if (!v && regenCodes && !regenSavedChecked) {
            toast.warning('请先勾选「我已安全保存这些恢复码」再关闭')
            return
          }
          onRegenOpenChange(v)
        }}
        dirty={!regenCodes && Boolean(regenPwd.trim() || regenCode.trim())}
        closeable={!regenPending}
        title={regenCodes ? '新的恢复码已生成' : '重新生成恢复码'}
        description={
          regenCodes
            ? '旧恢复码已全部作废，请保存以下 10 个新恢复码'
            : '重新生成后，之前保存的恢复码将立即作废'
        }
        footer={({ requestClose }) =>
          regenCodes ? (
            <Button
              variant="default"
              type="button"
              disabled={!regenSavedChecked}
              onClick={() => onRegenOpenChange(false)}
            >
              我已保存，关闭
            </Button>
          ) : (
            <>
              <Button type="button" variant="outline" onClick={requestClose} disabled={regenPending}>
                取消
              </Button>
              <Button variant="default" type="submit" form="totp-regen-form" disabled={regenPending}>
                {regenPending ? '生成中…' : '确认重新生成'}
              </Button>
            </>
          )
        }
      >
        {regenCodes ? (
          <RecoveryCodesPanel
            codes={regenCodes}
            username={username}
            savedConfirmed={regenSavedChecked}
            onSavedConfirmedChange={onRegenSavedCheckedChange}
          />
        ) : (
          <form id="totp-regen-form" onSubmit={onConfirmRegen} className="flex flex-col gap-3.5">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-reg-pwd">当前管理员密码</Label>
              <Input
                id="totp-reg-pwd"
                type="password"
                autoComplete="current-password"
                value={regenPwd}
                onChange={(e) => onRegenPwdChange(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="totp-reg-code">6 位动态验证码或恢复码</Label>
              <Input
                id="totp-reg-code"
                className="tabular-mono"
                placeholder="000000 或 xxxx-xxxx"
                autoComplete="one-time-code"
                value={regenCode}
                onChange={(e) => onRegenCodeChange(e.target.value)}
              />
            </div>
            {regenErr && <p className="m-0 text-[12px] text-destructive">{regenErr}</p>}
          </form>
        )}
      </Dialog>
    </>
  )
}
