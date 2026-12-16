import { useEffect, useRef, useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { toast } from 'sonner'
import {
  useUpdateNode,
  type NodeItem,
  type NodeQuotaAction,
  type NodeQuotaMode,
} from '@/api/nodes'
import { ApiError } from '@/api/http'
import { zodResolver } from '@/lib/form'
import { useModalDirty } from '@/lib/useDirtyForm'
import { isValidNodeAddress, NODE_ADDRESS_ERROR } from '@/lib/nodeAddress'
import { Dialog } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import {
  defaultQuotaFormState,
  quotaFormToPatch,
  type NodeQuotaFormState,
} from './nodes/nodeQuotaForm'
import { NodeRegionSelect } from './nodes/NodeRegionSelect'
import { NodeEgressIPPicker } from './nodes/NodeEgressIPPicker'
import { RelayAddressDetect } from './nodes/RelayAddressDetect'

const schema = z.object({
  name: z.string().trim().min(1, '请输入服务器名称').max(64, '名称过长'),
  address: z
    .string()
    .trim()
    .max(255, '地址过长')
    .refine((v) => !v || isValidNodeAddress(v), NODE_ADDRESS_ERROR),
  relay_address: z
    .string()
    .trim()
    .max(255, '中转专用地址过长')
    .refine((v) => !v || isValidNodeAddress(v), '中转专用地址必须是合法的域名、IPv4 或 IPv6 地址'),
  egress_ips: z.string().trim().max(2048, '出口 IP 列表过长'),
})

type FormValues = z.infer<typeof schema>

export function EditNodeDialog({
  open,
  onOpenChange,
  node,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  node: NodeItem
}) {
  const updateNode = useUpdateNode(node.id)
  const [countryCode, setCountryCode] = useState(node.country_code ?? '')
  const [quotaForm, setQuotaForm] = useState<NodeQuotaFormState>(() => defaultQuotaFormState(node))
  const {
    register,
    handleSubmit,
    reset,
    setValue,
    watch,
    formState: { errors, isDirty },
  } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: {
      name: node.name,
      address: node.address,
      relay_address: node.relay_address ?? '',
      egress_ips: node.egress_ips ?? '',
    },
  })

  const { dirty: extraDirty, rebaseline } = useModalDirty(open, { countryCode, quotaForm })
  const initNodeIdRef = useRef<number | null>(null)

  useEffect(() => {
    if (!open) {
      initNodeIdRef.current = null
      return
    }
    if (initNodeIdRef.current === node.id) return
    initNodeIdRef.current = node.id
    reset({
      name: node.name,
      address: node.address,
      relay_address: node.relay_address ?? '',
      egress_ips: node.egress_ips ?? '',
    })
    setCountryCode(node.country_code ?? '')
    setQuotaForm(defaultQuotaFormState(node))
    rebaseline()
    // 仅在弹窗打开或切换节点时初始化，避免后台轮询/窗口重聚焦冲掉未保存输入
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, node.id, reset, rebaseline])

  const onSubmit = async (values: FormValues) => {
    if (updateNode.isPending) return
    try {
      await updateNode.mutateAsync({
        name: values.name,
        address: values.address,
        relay_address: values.relay_address,
        egress_ips: values.egress_ips,
        country_code: countryCode,
        ...quotaFormToPatch(quotaForm),
      })
      toast.success(`服务器「${values.name}」已更新`)
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '更新服务器失败')
    }
  }

  const fillAddress = (ip: string) => {
    setValue('address', ip, { shouldDirty: true, shouldValidate: true })
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty || extraDirty}
      closeable={!updateNode.isPending}
      className="sm:max-w-[640px]"
      title={`编辑服务器 · ${node.name}`}
      footer={({ requestClose }) => (
        <>
          <Button
            type="button"
            variant="outline"
            onClick={requestClose}
            disabled={updateNode.isPending}
          >
            取消
          </Button>
          <Button
            variant="default"
            type="submit"
            form="edit-node-form"
            disabled={updateNode.isPending}
          >
            {updateNode.isPending ? '保存中…' : '保存'}
          </Button>
        </>
      )}
    >
      <form id="edit-node-form" onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-5">
        {/* 1. 基本信息 */}
        <section className="flex flex-col gap-3">
          <h4 className="m-0 text-[13px] font-semibold text-foreground">基本信息</h4>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="edit-node-name">服务器名称</Label>
            <Input id="edit-node-name" placeholder="例如：东京-1" {...register('name')} />
            {errors.name ? (
              <p className="m-0 text-[11.5px] text-destructive">{errors.name.message}</p>
            ) : (
              <p className="m-0 text-[11.5px] text-muted-foreground">
                用于面板展示及订阅节点命名模板中的 {'{{node}}'} 变量。
              </p>
            )}
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="edit-node-region">所在地区</Label>
            <NodeRegionSelect
              id="edit-node-region"
              value={countryCode}
              onChange={setCountryCode}
              autoGeoIp={node.address || node.reported_ipv4 || node.reported_ipv6}
              effectiveCountryCode={!node.country_code ? node.effective_country_code : undefined}
            />
            <p className="m-0 text-[11.5px] text-muted-foreground">
              修改所在地区或服务器名后，该服务器下仍为自动格式的入站名称将自动跟随更新，自定义名称保持不变。
            </p>
          </div>
        </section>

        {/* 2. 连接地址 */}
        <section className="flex flex-col gap-3.5 border-t border-border pt-4">
          <h4 className="m-0 text-[13px] font-semibold text-foreground">连接地址</h4>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="edit-node-address">公网地址（域名或 IP）</Label>
            <Input
              id="edit-node-address"
              className="tabular-mono"
              placeholder="留空则由 Agent 上报公网 IP 后自动填入"
              autoComplete="off"
              data-1p-ignore
              data-lpignore="true"
              spellCheck={false}
              {...register('address')}
            />
            {(node.reported_ipv4 || node.reported_ipv6) && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                <span className="text-[11.5px] text-muted-foreground">检测到的出口 IP：</span>
                {node.reported_ipv4 && (
                  <button
                    type="button"
                    onClick={() => fillAddress(node.reported_ipv4!)}
                    title="点击填入公网地址"
                    className="tabular-mono inline-flex items-center rounded-[6px] border border-border bg-muted px-2 py-0.5 text-[11.5px] text-foreground transition-colors hover:border-primary/50 hover:bg-primary-soft hover:text-primary-ink cursor-pointer"
                  >
                    IPv4: {node.reported_ipv4}
                  </button>
                )}
                {node.reported_ipv6 && (
                  <button
                    type="button"
                    onClick={() => fillAddress(node.reported_ipv6!)}
                    title="点击填入公网地址"
                    className="tabular-mono inline-flex items-center rounded-[6px] border border-border bg-muted px-2 py-0.5 text-[11.5px] text-foreground transition-colors hover:border-primary/50 hover:bg-primary-soft hover:text-primary-ink cursor-pointer"
                  >
                    IPv6: {node.reported_ipv6}
                  </button>
                )}
              </div>
            )}
            {errors.address ? (
              <p className="m-0 text-[11.5px] text-destructive">{errors.address.message}</p>
            ) : (
              <p className="m-0 text-[11.5px] text-muted-foreground">
                客户端直连与订阅下发使用的域名或公网 IP；留空时将由 Agent 下次上报公网 IP 自动填入。
              </p>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="edit-node-relay-addr">中转专用地址（可选）</Label>
            <RelayAddressDetect
              node={node}
              currentValue={watch('relay_address')}
              onSelect={(addr) => setValue('relay_address', addr, { shouldDirty: true, shouldValidate: true })}
            >
              <Input
                id="edit-node-relay-addr"
                className="tabular-mono min-w-0 flex-1"
                placeholder="例如：10.10.0.1 或专线域名（留空则使用公网地址）"
                autoComplete="off"
                data-1p-ignore
                data-lpignore="true"
                spellCheck={false}
                {...register('relay_address')}
              />
            </RelayAddressDetect>
            {errors.relay_address ? (
              <p className="m-0 text-[11.5px] text-destructive">{errors.relay_address.message}</p>
            ) : (
              <p className="m-0 text-[11.5px] text-muted-foreground">
                留空时中转入口自动使用公网地址；变更后指向本服务器的中转入口目标会自动同步。
              </p>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="edit-node-egress-ips">出口 IP（可选）</Label>
            <NodeEgressIPPicker
              id="edit-node-egress-ips"
              node={node}
              value={watch('egress_ips') ?? ''}
              onChange={(next) =>
                setValue('egress_ips', next, { shouldDirty: true, shouldValidate: true })
              }
            />
            {errors.egress_ips ? (
              <p className="m-0 text-[11.5px] text-destructive">{errors.egress_ips.message}</p>
            ) : (
              <p className="m-0 text-[11.5px] text-muted-foreground">
                IPLC / 多出口服务器访问落地机时对方看到的源 IP（自动与检测到的出口 IP 合并加入白名单与 IP 封禁保护列表）。
              </p>
            )}
          </div>
        </section>

        {/* 3. 流量额度与计费 */}
        <section className="flex flex-col gap-3.5 border-t border-border pt-4">
          <h4 className="m-0 text-[13px] font-semibold text-foreground">流量额度与计费</h4>

          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="edit-nq-quota">月流量上限 (GiB)</Label>
              <Input
                id="edit-nq-quota"
                type="number"
                step="any"
                min={0}
                className="tabular-mono"
                placeholder="0 或留空 = 不限"
                value={quotaForm.quotaGiB}
                onChange={(e) => setQuotaForm({ ...quotaForm, quotaGiB: e.target.value })}
              />
              <p className="m-0 text-[11.5px] text-muted-foreground">
                填 0 或留空表示不限制月流量。
              </p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label>计量方式</Label>
              <Select
                value={quotaForm.mode}
                onChange={(v) => setQuotaForm({ ...quotaForm, mode: v as NodeQuotaMode })}
                options={[
                  { value: 'both', label: '双向合计 (rx + tx)' },
                  { value: 'max', label: '取较大方向 (max)' },
                  { value: 'up', label: '仅计上行 (tx)' },
                  { value: 'down', label: '仅计下行 (rx)' },
                ]}
              />
              <p className="m-0 text-[11.5px] text-muted-foreground">
                按服务商计费口径选择双向、单向或取大值。
              </p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="edit-nq-reset-day">每月重置日 (1–31)</Label>
              <Input
                id="edit-nq-reset-day"
                type="number"
                min={1}
                max={31}
                className="tabular-mono"
                value={quotaForm.resetDay}
                onChange={(e) => setQuotaForm({ ...quotaForm, resetDay: e.target.value })}
              />
              <p className="m-0 text-[11.5px] text-muted-foreground">
                当月天数不足时自动按月末结算。
              </p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label>超额动作</Label>
              <Select
                value={quotaForm.action}
                onChange={(v) => setQuotaForm({ ...quotaForm, action: v as NodeQuotaAction })}
                options={[
                  { value: 'none', label: '仅记录告警事件' },
                  { value: 'disable_inbounds', label: '暂停该服务器全部入站' },
                ]}
              />
              <p className="m-0 text-[11.5px] text-muted-foreground">
                达到月流量上限后的自动处置策略。
              </p>
            </div>

            <div className="flex flex-col gap-1.5 sm:col-span-2">
              <Label htmlFor="edit-nq-calib">本周期校准值 (GiB，可正可负)</Label>
              <Input
                id="edit-nq-calib"
                type="number"
                step="any"
                className="tabular-mono"
                placeholder="例如：120 或 -50（对齐服务商面板已用流量）"
                value={quotaForm.calibGiB}
                onChange={(e) => setQuotaForm({ ...quotaForm, calibGiB: e.target.value })}
              />
              <p className="m-0 text-[11.5px] text-muted-foreground">
                用于在周期中途接入或对齐服务商账单，下个计费周期开始时自动清零。
              </p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="edit-nq-price">续费价格（展示文本）</Label>
              <Input
                id="edit-nq-price"
                maxLength={64}
                placeholder="例如：$5/月 或 ¥35/季"
                value={quotaForm.renewPrice}
                onChange={(e) => setQuotaForm({ ...quotaForm, renewPrice: e.target.value })}
              />
              <p className="m-0 text-[11.5px] text-muted-foreground">
                仅用于服务器卡片备注展示。
              </p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="edit-nq-renew-date">下次续费日期</Label>
              <Input
                id="edit-nq-renew-date"
                type="date"
                className="tabular-mono"
                value={quotaForm.renewDate}
                onChange={(e) => setQuotaForm({ ...quotaForm, renewDate: e.target.value })}
              />
              <p className="m-0 text-[11.5px] text-muted-foreground">
                到期前将在服务器详情页高亮提醒。
              </p>
            </div>
          </div>
        </section>
      </form>
    </Dialog>
  )
}
