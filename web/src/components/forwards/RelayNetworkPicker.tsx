import { Label } from '@/components/ui/label'
import { cn } from '@/lib/utils'

export type RelayNetworkOption = 'tcp' | 'tcp_udp' | 'udp'

export function RelayNetworkPicker({
  isHysteria2,
  upstreamNetwork,
  value,
  onChange,
  name = 'add-relay-network',
}: {
  isHysteria2: boolean
  /** 若目标为上游转发，传入其归一化后的协议（tcp | tcp_udp | udp）以做子集限制 */
  upstreamNetwork?: RelayNetworkOption | null
  value: RelayNetworkOption
  onChange: (next: RelayNetworkOption) => void
  name?: string
}) {
  const lockedUdp = isHysteria2 || upstreamNetwork === 'udp'
  const lockedTcp = !lockedUdp && upstreamNetwork === 'tcp'

  const options: Array<{ value: RelayNetworkOption; label: string; disabled: boolean }> = [
    { value: 'tcp', label: 'TCP', disabled: lockedUdp },
    { value: 'tcp_udp', label: 'TCP+UDP', disabled: lockedUdp || lockedTcp },
    { value: 'udp', label: 'UDP', disabled: !lockedUdp },
  ]
  const activeVal: RelayNetworkOption = lockedUdp
    ? 'udp'
    : lockedTcp
      ? 'tcp'
      : value === 'udp'
        ? 'tcp'
        : value

  return (
    <div className="flex flex-col gap-1.5">
      <Label>协议</Label>
      <div className="flex flex-wrap items-center gap-2" role="radiogroup" aria-label="转发协议">
        {options.map((opt) => {
          const checked = activeVal === opt.value
          return (
            <label
              key={opt.value}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-[6px] border px-3 py-1.5 text-[13px] transition-colors',
                opt.disabled
                  ? 'cursor-not-allowed border-border bg-muted/50 text-muted-foreground opacity-55'
                  : checked
                    ? 'cursor-pointer border-primary bg-primary-soft font-medium text-primary-ink'
                    : 'cursor-pointer border-border bg-muted text-foreground-secondary hover:text-foreground',
              )}
            >
              <input
                type="radio"
                name={name}
                value={opt.value}
                checked={checked}
                disabled={opt.disabled}
                onChange={() => {
                  if (!opt.disabled) onChange(opt.value)
                }}
              />
              <span>{opt.label}</span>
            </label>
          )
        })}
      </div>
      {isHysteria2 ? (
        <p className="text-[11px] text-muted-foreground">
          Hysteria2 基于 QUIC，仅支持 UDP 转发，已自动锁定为 UDP。
        </p>
      ) : lockedUdp ? (
        <p className="text-[11px] text-muted-foreground">
          上游转发仅开启 UDP，本层已自动锁定为 UDP。
        </p>
      ) : lockedTcp ? (
        <p className="text-[11px] text-muted-foreground">
          上游转发仅开启 TCP，本层只能选择 TCP（TCP+UDP 已禁用）。
        </p>
      ) : (
        <p className="text-[11px] text-muted-foreground">
          默认仅转发 TCP；如客户端需走 UDP 流量可切换为 TCP+UDP。
        </p>
      )}
    </div>
  )
}
