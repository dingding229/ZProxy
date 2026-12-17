import { Dices } from 'lucide-react'
import type { SS2022Method } from '@/api/types'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { SwitchRow } from '../SwitchRow'
import type { SectionProps } from '../types'
import { PortCheckMessage, PortCheckStatusHint } from '../useLivePortCheck'
import { ShadowTLSSection } from './ShadowTLSSection'

export function Ss2022Section({
  form,
  isEdit,
  nodeId,
  randomPortBusy,
  onRequestRandomRange,
  portCheck,
}: SectionProps) {
  const method = form.watch('ss2022.method')
  const serverKey = form.watch('ss2022.serverKey')
  const udp = form.watch('ss2022.udp')
  const portRangeStart = form.watch('ss2022.portRangeStart')
  const portRangeEnd = form.watch('ss2022.portRangeEnd')
  const ssErrors = form.formState.errors.ss2022
  const isChacha = method === '2022-blake3-chacha20-poly1305'

  return (
    <>
      <div className={isChacha ? 'flex flex-col gap-1.5 sm:col-span-2' : 'flex flex-col gap-1.5'}>
        <Label>加密方式</Label>
        <Select
          value={method}
          onChange={(v) => form.setValue('ss2022.method', v as SS2022Method, { shouldDirty: true })}
          options={[
            { value: '2022-blake3-aes-128-gcm', label: '2022-blake3-aes-128-gcm' },
            { value: '2022-blake3-aes-256-gcm', label: '2022-blake3-aes-256-gcm' },
            {
              value: '2022-blake3-chacha20-poly1305',
              label: '2022-blake3-chacha20-poly1305（每用户独占端口）',
            },
          ]}
          className="w-full"
        />
        {ssErrors?.method?.message && (
          <p className="text-[12px] text-destructive">{ssErrors.method.message}</p>
        )}
      </div>

      {isChacha ? (
        <>
          <div className="flex flex-col gap-1.5">
            <div className="flex min-h-5 items-center justify-between gap-2">
              <Label htmlFor="ib-ss-pstart">端口范围起始</Label>
            </div>
            <Input
              id="ib-ss-pstart"
              type="number"
              min={1}
              max={65535}
              className="tabular-mono"
              value={portRangeStart}
              onChange={(e) => form.setValue('ss2022.portRangeStart', e.target.value, { shouldDirty: true })}
              onBlur={portCheck?.triggerNow}
              placeholder="20000"
            />
            {ssErrors?.portRangeStart?.message && (
              <p className="text-[12px] text-destructive">{ssErrors.portRangeStart.message}</p>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <div className="flex min-h-5 items-center justify-between gap-2">
              <Label htmlFor="ib-ss-pend">端口范围结束</Label>
              {portCheck && <PortCheckStatusHint state={portCheck} />}
            </div>
            <div className="flex items-center gap-1.5">
              <Input
                id="ib-ss-pend"
                type="number"
                min={1}
                max={65535}
                className="tabular-mono min-w-0 flex-1"
                value={portRangeEnd}
                onChange={(e) => form.setValue('ss2022.portRangeEnd', e.target.value, { shouldDirty: true })}
                onBlur={portCheck?.triggerNow}
                placeholder="20100"
              />
              {onRequestRandomRange && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={randomPortBusy || !nodeId || nodeId <= 0}
                  title={!nodeId || nodeId <= 0 ? '请先选择所属服务器' : '随机生成一段连续可用端口'}
                  aria-label="随机生成可用端口范围"
                  onClick={() =>
                    onRequestRandomRange({
                      network: udp ? 'tcp+udp' : 'tcp',
                      startField: 'ss2022.portRangeStart',
                      endField: 'ss2022.portRangeEnd',
                      defaultCount: 101,
                    })
                  }
                >
                  <Dices className="size-3.5" />
                  随机
                </Button>
              )}
            </div>
            {ssErrors?.portRangeEnd?.message ? (
              <p className="text-[12px] text-destructive">{ssErrors.portRangeEnd.message}</p>
            ) : portCheck ? (
              <PortCheckMessage state={portCheck}>
                <span>
                  {isEdit
                    ? 'ChaCha20 每用户独立端口；修改端口后客户端需要更新订阅'
                    : 'ChaCha20 不支持多用户 EIH，每名授权用户独立分配端口'}
                </span>
              </PortCheckMessage>
            ) : (
              <span className="text-[12px] text-muted-foreground">
                {isEdit
                  ? 'ChaCha20 每用户独立端口；修改端口后客户端需要更新订阅'
                  : 'ChaCha20 不支持多用户 EIH，每名授权用户独立分配端口'}
              </span>
            )}
          </div>
        </>
      ) : (
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="ib-skey">服务端密钥（Base64，留空自动生成）</Label>
          <Input
            id="ib-skey"
            className="tabular-mono"
            value={serverKey}
            onChange={(e) => form.setValue('ss2022.serverKey', e.target.value, { shouldDirty: true })}
            placeholder="留空由主控自动生成"
          />
          {ssErrors?.serverKey?.message && (
            <p className="text-[12px] text-destructive">{ssErrors.serverKey.message}</p>
          )}
        </div>
      )}

      <div className="sm:col-span-2">
        <SwitchRow
          title="启用 UDP 转发"
          checked={udp}
          onChange={(v) => form.setValue('ss2022.udp', v, { shouldDirty: true })}
        />
      </div>

      <ShadowTLSSection form={form} />
    </>
  )
}
