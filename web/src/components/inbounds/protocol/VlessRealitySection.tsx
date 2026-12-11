import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SwitchRow } from '../SwitchRow'
import { RealitySecuritySection } from '../security/RealitySecuritySection'
import type { SectionProps } from '../types'

export function VlessRealitySection({ form, isEdit }: SectionProps) {
  const udp = form.watch('vless.udp')
  const flowErr = form.formState.errors.vless?.flow?.message

  return (
    <>
      <RealitySecuritySection
        form={form}
        isEdit={isEdit}
        slotAfterShortIds={
          <div className="flex flex-col gap-1.5">
            <Label>流控（Flow）</Label>
            <Input disabled value="无（Vision 将在后续版本支持）" />
            {flowErr && <p className="text-[12px] text-destructive">{flowErr}</p>}
          </div>
        }
      />
      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 UDP 转发"
          checked={udp}
          onChange={(v) => form.setValue('vless.udp', v, { shouldDirty: true })}
        />
      </div>
    </>
  )
}
