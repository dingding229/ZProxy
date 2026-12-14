import type { AlertChannel, AlertChannelType } from '@/api/alerts'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'

export function AlertChannelDialog({
  open,
  onOpenChange,
  editing,
  chName,
  onChNameChange,
  chType,
  onChTypeChange,
  chEnabled,
  onChEnabledChange,
  whURL,
  onWhURLChange,
  tgChatID,
  onTgChatIDChange,
  tgAPIBase,
  onTgAPIBaseChange,
  chSecret,
  onChSecretChange,
  clearSecret,
  onClearSecretChange,
  saving,
  onSave,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  editing: AlertChannel | null
  chName: string
  onChNameChange: (v: string) => void
  chType: AlertChannelType
  onChTypeChange: (v: AlertChannelType) => void
  chEnabled: boolean
  onChEnabledChange: (v: boolean) => void
  whURL: string
  onWhURLChange: (v: string) => void
  tgChatID: string
  onTgChatIDChange: (v: string) => void
  tgAPIBase: string
  onTgAPIBaseChange: (v: string) => void
  chSecret: string
  onChSecretChange: (v: string) => void
  clearSecret: boolean
  onClearSecretChange: (v: boolean) => void
  saving: boolean
  onSave: () => void
}) {
  const { dirty: isDirty } = useModalDirty(
    open,
    {
      chName,
      chType: editing ? chType : '',
      chEnabled,
      whURL,
      tgChatID,
      tgAPIBase,
      chSecret,
      clearSecret,
    },
    { resetKey: editing?.id ?? 'new' },
  )

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty}
      closeable={!saving}
      title={editing ? '编辑通知渠道' : '新增通知渠道'}
      description="凭据（Bot Token / Webhook Secret）将加密存储，保存后仅脱敏显示"
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" size="sm" onClick={requestClose} disabled={saving}>
            取消
          </Button>
          <Button variant="default" size="sm" disabled={saving} onClick={onSave}>
            {saving ? '保存中…' : '保存'}
          </Button>
        </>
      )}
    >
      <div className="flex flex-col gap-3.5">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="alert-ch-name">渠道名称</Label>
          <Input
            id="alert-ch-name"
            placeholder="例如：运维 Telegram / 飞书 Webhook"
            value={chName}
            onChange={(e) => onChNameChange(e.target.value)}
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <Label>渠道类型</Label>
          <Select
            ariaLabel="渠道类型"
            value={chType}
            disabled={editing !== null}
            onChange={(v) => onChTypeChange(v as AlertChannelType)}
            options={[
              { value: 'webhook', label: '通用 Webhook' },
              { value: 'telegram', label: 'Telegram Bot' },
            ]}
          />
        </div>

        {chType === 'webhook' ? (
          <>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="alert-wh-url">Webhook URL</Label>
              <Input
                id="alert-wh-url"
                placeholder="https://example.com/webhook"
                value={whURL}
                onChange={(e) => onWhURLChange(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="alert-wh-secret">
                签名密钥 Secret（可选，用于 HMAC-SHA256 头 X-ZProxy-Signature）
              </Label>
              <Input
                id="alert-wh-secret"
                type="password"
                placeholder={editing?.has_secret ? '留空保持原密钥不变' : '可选'}
                value={chSecret}
                onChange={(e) => onChSecretChange(e.target.value)}
              />
              {editing?.has_secret && (
                <label className="flex items-center gap-2 text-[12px] text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={clearSecret}
                    onChange={(e) => onClearSecretChange(e.target.checked)}
                  />
                  清除现有签名密钥
                </label>
              )}
            </div>
          </>
        ) : (
          <>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="alert-tg-chat">Chat ID（多个用逗号分隔）</Label>
              <Input
                id="alert-tg-chat"
                placeholder="例如：-1001234567890"
                value={tgChatID}
                onChange={(e) => onTgChatIDChange(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="alert-tg-token">Bot Token</Label>
              <Input
                id="alert-tg-token"
                type="password"
                placeholder={editing?.has_secret ? '留空保持原 Token 不变' : '123456:ABC-DEF...'}
                value={chSecret}
                onChange={(e) => onChSecretChange(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="alert-tg-base">自定义 API Base URL（可选，默认官方 API）</Label>
              <Input
                id="alert-tg-base"
                placeholder="https://api.telegram.org"
                value={tgAPIBase}
                onChange={(e) => onTgAPIBaseChange(e.target.value)}
              />
            </div>
          </>
        )}

        <label className="flex items-center gap-2 text-[13px] text-foreground">
          <input
            type="checkbox"
            checked={chEnabled}
            onChange={(e) => onChEnabledChange(e.target.checked)}
          />
          启用该渠道
        </label>
      </div>
    </Dialog>
  )
}
