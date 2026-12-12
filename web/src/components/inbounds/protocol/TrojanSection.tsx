import { SwitchRow } from '../SwitchRow'
import { TlsSecuritySection } from '../security/TlsSecuritySection'
import { RealitySecuritySection } from '../security/RealitySecuritySection'
import type { SectionProps } from '../types'

export function TrojanSection({ form, isEdit }: SectionProps) {
  const security = form.watch('security')
  const udp = form.watch('trojan.udp')

  return (
    <>
      {security === 'tls' && <TlsSecuritySection form={form} isEdit={isEdit} />}
      {security === 'reality' && <RealitySecuritySection form={form} isEdit={isEdit} />}
      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 UDP 转发"
          checked={udp}
          onChange={(v) => form.setValue('trojan.udp', v, { shouldDirty: true })}
        />
      </div>
    </>
  )
}
