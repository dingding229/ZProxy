import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SwitchRow } from '../SwitchRow'
import type { SectionProps } from '../types'

export function Socks5Section({ form }: SectionProps) {
  const udp = form.watch('socks5.udp')
  const udpPort = form.watch('socks5.udpPort')
  const fbStart = form.watch('socks5.udpFallbackPortStart')
  const fbEnd = form.watch('socks5.udpFallbackPortEnd')
  const s5Errors = form.formState.errors.socks5

  return (
    <>
      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 UDP ASSOCIATE"
          description="允许 Socks5 转发 UDP 数据包（默认复用与 TCP 相同的单个 UDP 端口）"
          checked={udp}
          onChange={(v) => form.setValue('socks5.udp', v, { shouldDirty: true })}
        />
      </div>

      {udp && (
        <>
          <div className="flex flex-col gap-1.5 sm:col-span-2">
            <Label htmlFor="ib-s5-udp-port">UDP 端口（默认同 TCP 端口）</Label>
            <Input
              id="ib-s5-udp-port"
              type="number"
              min={1}
              max={65535}
              className="tabular-mono"
              value={udpPort}
              onChange={(e) => form.setValue('socks5.udpPort', e.target.value, { shouldDirty: true })}
              placeholder="留空默认复用 TCP 端口"
            />
            <p className="text-[12px] text-muted-foreground">
              单端口复用所有 SOCKS5 UDP 关联；如无特殊需要留空即可。
            </p>
            {s5Errors?.udpPort?.message && (
              <p className="text-[12px] text-destructive">{s5Errors.udpPort.message}</p>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-s5-fb-start">歧义回退端口起始（可选）</Label>
            <Input
              id="ib-s5-fb-start"
              type="number"
              min={1024}
              max={65535}
              className="tabular-mono"
              value={fbStart}
              onChange={(e) =>
                form.setValue('socks5.udpFallbackPortStart', e.target.value, { shouldDirty: true })
              }
              placeholder="留空自动分配，如 44200"
            />
            {s5Errors?.udpFallbackPortStart?.message && (
              <p className="text-[12px] text-destructive">{s5Errors.udpFallbackPortStart.message}</p>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ib-s5-fb-end">歧义回退端口结束（可选）</Label>
            <Input
              id="ib-s5-fb-end"
              type="number"
              min={1024}
              max={65535}
              className="tabular-mono"
              value={fbEnd}
              onChange={(e) =>
                form.setValue('socks5.udpFallbackPortEnd', e.target.value, { shouldDirty: true })
              }
              placeholder="留空自动分配，如 44215"
            />
            {s5Errors?.udpFallbackPortEnd?.message && (
              <p className="text-[12px] text-destructive">{s5Errors.udpFallbackPortEnd.message}</p>
            )}
          </div>

          <p className="-mt-1 text-[12px] text-muted-foreground sm:col-span-2">
            同出口 IP 并发多个未锁定 UDP 关联时分配独立临时端口；开启端口防护时建议配置小范围（1024–65535，跨度不超过 256）以便防火墙放行。
          </p>
        </>
      )}
    </>
  )
}
