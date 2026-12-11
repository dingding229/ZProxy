import { SwitchRow } from '../SwitchRow'
import { TlsSecuritySection } from '../security/TlsSecuritySection'
import type { SectionProps } from '../types'

export function VmessSection({ form, isEdit }: SectionProps) {
  const security = form.watch('security')
  const udp = form.watch('vmess.udp')

  return (
    <>
      {security === 'tls' && <TlsSecuritySection form={form} isEdit={isEdit} />}
      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 UDP 转发"
          checked={udp}
          onChange={(v) => form.setValue('vmess.udp', v, { shouldDirty: true })}
        />
      </div>
    </>
  )
}
