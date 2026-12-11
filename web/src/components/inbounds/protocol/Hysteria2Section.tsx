import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SwitchRow } from '../SwitchRow'
import { TlsSecuritySection } from '../security/TlsSecuritySection'
import type { SectionProps } from '../types'

export function Hysteria2Section({ form, isEdit }: SectionProps) {
  const obfsPassword = form.watch('hysteria2.obfsPassword')
  const upMbps = form.watch('hysteria2.upMbps')
  const downMbps = form.watch('hysteria2.downMbps')
  const ignoreClientBandwidth = form.watch('hysteria2.ignoreClientBandwidth')
  const udp = form.watch('hysteria2.udp')
  const portHopStart = form.watch('hysteria2.portHopStart')
  const portHopEnd = form.watch('hysteria2.portHopEnd')
  const hy2Errors = form.formState.errors.hysteria2

  return (
    <>
      <TlsSecuritySection form={form} isEdit={isEdit} />

      <div className="flex flex-col gap-1.5 sm:col-span-2">
        <Label htmlFor="ib-hy2-obfs">Salamander 混淆密码（可选）</Label>
        <Input
          id="ib-hy2-obfs"
          className="tabular-mono"
          value={obfsPassword}
          onChange={(e) => form.setValue('hysteria2.obfsPassword', e.target.value, { shouldDirty: true })}
          placeholder="留空关闭；非空至少 4 字节"
        />
        {hy2Errors?.obfsPassword?.message && (
          <p className="text-[12px] text-destructive">{hy2Errors.obfsPassword.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-hy2-up">服务端发送上限（Mbps）</Label>
        <Input
          id="ib-hy2-up"
          type="number"
          min={0}
          className="tabular-mono"
          value={upMbps}
          onChange={(e) => form.setValue('hysteria2.upMbps', e.target.value, { shouldDirty: true })}
          placeholder="0 或留空表示不限"
        />
        {hy2Errors?.upMbps?.message && (
          <p className="text-[12px] text-destructive">{hy2Errors.upMbps.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-hy2-down">服务端接收上限（Mbps）</Label>
        <Input
          id="ib-hy2-down"
          type="number"
          min={0}
          className="tabular-mono"
          value={downMbps}
          onChange={(e) => form.setValue('hysteria2.downMbps', e.target.value, { shouldDirty: true })}
          placeholder="0 或留空表示不限"
        />
        {hy2Errors?.downMbps?.message && (
          <p className="text-[12px] text-destructive">{hy2Errors.downMbps.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-hy2-hop-start">端口跳跃起始（可选）</Label>
        <Input
          id="ib-hy2-hop-start"
          type="number"
          min={1}
          max={65535}
          className="tabular-mono"
          value={portHopStart}
          onChange={(e) => form.setValue('hysteria2.portHopStart', e.target.value, { shouldDirty: true })}
          placeholder="留空不启用，如 20000"
        />
        {hy2Errors?.portHopStart?.message && (
          <p className="text-[12px] text-destructive">{hy2Errors.portHopStart.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <Label htmlFor="ib-hy2-hop-end">端口跳跃结束（可选）</Label>
        <Input
          id="ib-hy2-hop-end"
          type="number"
          min={1}
          max={65535}
          className="tabular-mono"
          value={portHopEnd}
          onChange={(e) => form.setValue('hysteria2.portHopEnd', e.target.value, { shouldDirty: true })}
          placeholder="留空不启用，如 50000"
        />
        {hy2Errors?.portHopEnd?.message && (
          <p className="text-[12px] text-destructive">{hy2Errors.portHopEnd.message}</p>
        )}
      </div>

      <div className="flex flex-col gap-2.5 sm:col-span-2">
        <SwitchRow
          title="忽略客户端带宽声明"
          description="开启后禁用 Brutal 拥塞控制，改用 BBR"
          checked={ignoreClientBandwidth}
          onChange={(v) => form.setValue('hysteria2.ignoreClientBandwidth', v, { shouldDirty: true })}
        />
        <SwitchRow
          title="启用 UDP 转发"
          checked={udp}
          onChange={(v) => form.setValue('hysteria2.udp', v, { shouldDirty: true })}
        />
      </div>
    </>
  )
}
