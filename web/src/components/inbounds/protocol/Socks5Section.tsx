import { SwitchRow } from '../SwitchRow'
import type { SectionProps } from '../types'

export function Socks5Section({ form }: SectionProps) {
  const udp = form.watch('socks5.udp')
  return (
    <div className="sm:col-span-2">
      <SwitchRow
        title="启用 UDP ASSOCIATE"
        description="允许 Socks5 转发 UDP 数据包"
        checked={udp}
        onChange={(v) => form.setValue('socks5.udp', v, { shouldDirty: true })}
      />
    </div>
  )
}
