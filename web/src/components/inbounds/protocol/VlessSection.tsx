import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SwitchRow } from '../SwitchRow'
import { TlsSecuritySection } from '../security/TlsSecuritySection'
import { RealitySecuritySection } from '../security/RealitySecuritySection'
import type { SectionProps } from '../types'

export function VlessSection({ form, isEdit }: SectionProps) {
  const transport = form.watch('transport')
  const security = form.watch('security')
  const flow = form.watch('vless.flow')
  const udp = form.watch('vless.udp')
  const vlessErrors = form.formState.errors.vless

  const allowVision = transport === 'tcp' && (security === 'tls' || security === 'reality')

  const flowField = allowVision ? (
    <div className="flex flex-col gap-1.5">
      <Label>流控（Flow）</Label>
      <Select
        value={flow || 'none'}
        onChange={(v) => form.setValue('vless.flow', v === 'xtls-rprx-vision' ? 'xtls-rprx-vision' : '')}
        options={[
          { value: 'none', label: '无' },
          { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision（Vision）' },
        ]}
        className="w-full"
      />
      {vlessErrors?.flow?.message && (
        <p className="text-[12px] text-destructive">{vlessErrors.flow.message}</p>
      )}
    </div>
  ) : null

  return (
    <>
      {security === 'tls' && <TlsSecuritySection form={form} isEdit={isEdit} />}
      {security === 'reality' && (
        <RealitySecuritySection form={form} isEdit={isEdit} slotAfterShortIds={flowField} />
      )}
      {security !== 'reality' && flowField}

      <div className="flex flex-col gap-1.5 sm:col-span-2">
        <Label>加密模式（decryption）</Label>
        <Input disabled value="none（VLESS Encryption 将在 X2 支持）" />
      </div>

      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 UDP 转发"
          checked={udp}
          onChange={(v) => form.setValue('vless.udp', v)}
        />
      </div>
    </>
  )
}
