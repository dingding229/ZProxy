import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SwitchRow } from '../SwitchRow'
import type { SectionProps } from '../types'

interface ShadowTLSSectionProps {
  form: SectionProps['form']
  onToggle?: (enabled: boolean) => void
}

export function ShadowTLSSection({ form, onToggle }: ShadowTLSSectionProps) {
  const enabled = form.watch('shadowtls.enabled')
  const handshake = form.watch('shadowtls.handshake')
  const strictMode = form.watch('shadowtls.strictMode')
  const stlsErrors = form.formState.errors.shadowtls

  const switchRow = (
    <SwitchRow
      title="启用 ShadowTLS v3 外层封装"
      description="将流量伪装为正常 TLS 1.3 握手，使用每用户独立密码；支持 Surge / mihomo / sing-box 订阅"
      checked={enabled}
      onChange={(v) => {
        form.setValue('shadowtls.enabled', v, { shouldDirty: true })
        if (v && !handshake.trim()) {
          form.setValue('shadowtls.handshake', 'www.microsoft.com:443', { shouldDirty: true })
        }
        onToggle?.(v)
      }}
    />
  )

  if (!enabled) {
    return (
      <div className="sm:col-span-2" data-shadowtls-section="off">
        {switchRow}
      </div>
    )
  }

  return (
    <div
      className="flex flex-col gap-3 rounded-[6px] border border-border bg-muted/20 p-3 sm:col-span-2"
      data-shadowtls-section="on"
    >
      {switchRow}

      <div className="grid grid-cols-1 gap-3 pt-1 sm:grid-cols-2">
        <div className="flex flex-col gap-1.5 sm:col-span-2">
          <Label htmlFor="ib-stls-handshake">握手服务器（host:port）</Label>
          <Input
            id="ib-stls-handshake"
            className="tabular-mono"
            value={handshake}
            onChange={(e) => form.setValue('shadowtls.handshake', e.target.value, { shouldDirty: true })}
            placeholder="www.microsoft.com:443"
          />
          {stlsErrors?.handshake?.message ? (
            <p className="text-[12px] text-destructive">{stlsErrors.handshake.message}</p>
          ) : (
            <span className="text-[12px] text-muted-foreground">
              需支持 TLS 1.3；密码错误或浏览器探测时流量将透明转发到此目标
            </span>
          )}
        </div>

        <div className="sm:col-span-2">
          <SwitchRow
            title="严格模式（strict_mode）"
            description="要求 TLS 1.3 握手符合严格校验，提升抗主动探测能力"
            checked={strictMode}
            onChange={(v) => form.setValue('shadowtls.strictMode', v, { shouldDirty: true })}
          />
        </div>
      </div>
    </div>
  )
}
