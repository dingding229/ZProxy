import { Label } from '@/components/ui/label'
import { TlsSecuritySection } from '../security/TlsSecuritySection'
import { RealitySecuritySection } from '../security/RealitySecuritySection'
import type { SectionProps } from '../types'

export function AnytlsSection({ form, isEdit }: SectionProps) {
  const security = form.watch('security')
  const paddingScheme = form.watch('anytls.paddingScheme')
  const paddingErr = form.formState.errors.anytls?.paddingScheme?.message

  return (
    <>
      {security === 'reality' ? (
        <RealitySecuritySection form={form} isEdit={isEdit} />
      ) : (
        <TlsSecuritySection form={form} isEdit={isEdit} />
      )}

      <div className="flex flex-col gap-1.5 sm:col-span-2">
        <Label htmlFor="ib-padding">填充策略（可选，每行一条）</Label>
        <textarea
          id="ib-padding"
          rows={3}
          value={paddingScheme}
          onChange={(e) => form.setValue('anytls.paddingScheme', e.target.value, { shouldDirty: true })}
          placeholder="留空使用协议默认填充方案"
          className="w-full rounded-[6px] border border-border-strong bg-card px-2.5 py-2 font-mono text-[12px] leading-relaxed text-foreground outline-none transition-colors placeholder:text-muted-subtle focus:border-primary focus:ring-[3px] focus:ring-ring"
        />
        {paddingErr ? (
          <p className="text-[12px] text-destructive">{paddingErr}</p>
        ) : (
          <span className="text-[12px] text-muted-foreground">
            AnyTLS 协议内置 UDP over TCP（UoT），无需单独配置 UDP 开关。
          </span>
        )}
      </div>
    </>
  )
}
