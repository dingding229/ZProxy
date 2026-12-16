import { useEffect, useMemo, useState } from 'react'
import { AlertTriangle, ShieldBan } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import {
  ipBlockCreateErrorSchema,
  useCreateIPBlocks,
  type IPBlockCreateError,
} from '@/api/ipBlocks'
import { useNodes } from '@/api/nodes'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SegmentedControl } from '@/components/ui/tabs'
import { MAX_IP_BLOCK_BATCH, parseIPBlockLines } from '@/lib/ipBlockUtils'
import { useModalDirty } from '@/lib/useDirtyForm'

export interface IPBlockAddDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Pre-fill one or more IP/CIDR lines (e.g. from one-click 「屏蔽此 IP」). */
  initialPrefix?: string
  /** Default duration in minutes (0 = permanent). Defaults to 1440 (1 day). */
  defaultDurationMin?: number
  defaultRemark?: string
  title?: string
}

type DurationPreset = '60' | '1440' | '10080' | '43200' | '0' | 'custom'

const DURATION_PRESETS: Array<{ value: DurationPreset; label: string }> = [
  { value: '60', label: '1 小时' },
  { value: '1440', label: '1 天' },
  { value: '10080', label: '7 天' },
  { value: '43200', label: '30 天' },
  { value: '0', label: '永久' },
  { value: 'custom', label: '自定义' },
]

function durationToPreset(minutes: number): { preset: DurationPreset; custom: string } {
  if (minutes === 60) return { preset: '60', custom: '60' }
  if (minutes === 1440) return { preset: '1440', custom: '1440' }
  if (minutes === 10080) return { preset: '10080', custom: '10080' }
  if (minutes === 43200) return { preset: '43200', custom: '43200' }
  if (minutes === 0) return { preset: '0', custom: '60' }
  return { preset: 'custom', custom: String(Math.max(1, minutes)) }
}

function extractErrorsFromApiError(err: unknown): IPBlockCreateError[] {
  if (!(err instanceof ApiError) || !err.data || typeof err.data !== 'object') {
    return []
  }
  const raw = (err.data as { errors?: unknown }).errors
  if (!Array.isArray(raw)) return []
  const out: IPBlockCreateError[] = []
  for (const item of raw) {
    const parsed = ipBlockCreateErrorSchema.safeParse(item)
    if (parsed.success) out.push(parsed.data)
  }
  return out
}

export function IPBlockAddDialog({
  open,
  onOpenChange,
  initialPrefix = '',
  defaultDurationMin = 1440,
  defaultRemark = '',
  title,
}: IPBlockAddDialogProps) {
  const nodesQ = useNodes()
  const createM = useCreateIPBlocks()

  const [prefixesText, setPrefixesText] = useState('')
  const [scope, setScope] = useState<'all' | 'selected'>('all')
  const [selectedNodeIds, setSelectedNodeIds] = useState<number[]>([])
  const [durationPreset, setDurationPreset] = useState<DurationPreset>('1440')
  const [customMinutes, setCustomMinutes] = useState('1440')
  const [remark, setRemark] = useState('')
  const [serverErrors, setServerErrors] = useState<IPBlockCreateError[]>([])
  const [submitBanner, setSubmitBanner] = useState('')

  const { dirty: isDirty, rebaseline } = useModalDirty(open, {
    prefixesText,
    scope,
    selectedNodeIds: [...selectedNodeIds].sort((a, b) => a - b),
    durationPreset,
    customMinutes,
    remark,
  })

  useEffect(() => {
    if (!open) return
    setPrefixesText(initialPrefix ? initialPrefix.trim() : '')
    setScope('all')
    setSelectedNodeIds([])
    const init = durationToPreset(defaultDurationMin)
    setDurationPreset(init.preset)
    setCustomMinutes(init.custom)
    setRemark(defaultRemark)
    setServerErrors([])
    setSubmitBanner('')
    rebaseline()
  }, [open, initialPrefix, defaultDurationMin, defaultRemark, rebaseline])

  const parsed = useMemo(() => parseIPBlockLines(prefixesText), [prefixesText])
  const nodes = nodesQ.data ?? []

  const resolvedDurationMin = useMemo(() => {
    if (durationPreset === 'custom') {
      const n = Number(customMinutes.trim())
      return Number.isInteger(n) && n >= 1 ? n : -1
    }
    return Number(durationPreset)
  }, [durationPreset, customMinutes])

  const tooMany = parsed.valid.length > MAX_IP_BLOCK_BATCH
  const canSubmit =
    !createM.isPending &&
    parsed.valid.length > 0 &&
    parsed.invalid.length === 0 &&
    !tooMany &&
    resolvedDurationMin >= 0 &&
    (scope === 'all' || selectedNodeIds.length > 0)

  const toggleNode = (id: number) => {
    setSelectedNodeIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    )
  }

  const handleSubmit = async () => {
    if (!canSubmit) return
    setServerErrors([])
    setSubmitBanner('')

    try {
      const res = await createM.mutateAsync({
        prefixes: parsed.valid,
        remark: remark.trim(),
        node_ids: scope === 'all' ? [] : selectedNodeIds,
        duration_min: resolvedDurationMin,
      })

      if (res.errors.length === 0) {
        toast.success(`已添加 ${res.items.length} 条 IP 屏蔽规则`)
        onOpenChange(false)
        return
      }

      setServerErrors(res.errors)
      if (res.items.length > 0) {
        toast.warning(`成功添加 ${res.items.length} 条，${res.errors.length} 条失败`)
        setSubmitBanner(`已成功添加 ${res.items.length} 条，以下 ${res.errors.length} 条未添加成功：`)
        setPrefixesText(res.errors.map((e) => e.prefix).join('\n'))
      } else {
        setSubmitBanner(`以下 ${res.errors.length} 条未添加成功：`)
      }
    } catch (err) {
      const errs = extractErrorsFromApiError(err)
      if (errs.length > 0) {
        setServerErrors(errs)
        setSubmitBanner(`添加失败（共 ${errs.length} 条）：`)
      } else {
        const msg = err instanceof Error ? err.message : '添加屏蔽失败'
        setSubmitBanner(msg)
        toast.error(msg)
      }
    }
  }

  const dialogTitle = title ?? (initialPrefix ? '屏蔽来源 IP' : '添加 IP 屏蔽')

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!createM.isPending) onOpenChange(next)
      }}
      dirty={isDirty}
      closeable={!createM.isPending}
      title={dialogTitle}
      description="支持单个 IPv4 / IPv6 或 CIDR 网段，按来源 IP 在服务器入口处拦截连接。"
      wide
      footer={({ requestClose }) => (
        <>
          <Button
            variant="outline"
            onClick={requestClose}
            disabled={createM.isPending}
          >
            取消
          </Button>
          <Button
            variant="destructive"
            onClick={() => void handleSubmit()}
            disabled={!canSubmit}
          >
            <ShieldBan className="size-3.5" />
            {createM.isPending ? '提交中…' : '确认屏蔽'}
          </Button>
        </>
      )}
    >
      <div className="flex flex-col gap-4">
        <div className="flex items-start gap-2.5 rounded-[10px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12px] leading-relaxed text-warning">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            注意：同一网络（如公司、校园、运营商共享出口）的其他用户也会被一起屏蔽。请谨慎屏蔽网段或公共出口 IP。
          </span>
        </div>

        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between gap-2">
            <Label htmlFor="ipblock-prefixes">IP / CIDR 列表（每行一条，最多 {MAX_IP_BLOCK_BATCH} 条）</Label>
            {parsed.totalNonEmpty > 0 && (
              <span className="tabular-mono text-[11px] text-muted-foreground">
                有效 {parsed.valid.length} 条
                {parsed.invalid.length > 0 ? ` · 无效 ${parsed.invalid.length} 条` : ''}
              </span>
            )}
          </div>
          <textarea
            id="ipblock-prefixes"
            rows={initialPrefix ? 3 : 5}
            value={prefixesText}
            onChange={(e) => setPrefixesText(e.target.value)}
            placeholder={'203.0.113.42\n198.51.100.0/24\n2001:db8::1'}
            className="w-full rounded-[6px] border border-input bg-card px-3 py-2 font-mono text-[12px] leading-relaxed text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none focus:ring-2 focus:ring-ring/20"
          />
          <p className="m-0 text-[11px] text-muted-foreground">
            IPv4 掩码须在 /8–/32 之间，IPv6 掩码须在 /16–/128 之间；禁止屏蔽 0.0.0.0/0、::/0 及受保护的系统地址。
          </p>
          {tooMany && (
            <p className="m-0 text-[12px] font-medium text-destructive">
              单次最多提交 {MAX_IP_BLOCK_BATCH} 条，当前已输入 {parsed.valid.length} 条。
            </p>
          )}
          {parsed.invalid.length > 0 && (
            <div className="rounded-[8px] border border-destructive/30 bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
              <div className="font-medium">以下行格式不正确，请修正后再提交：</div>
              <ul className="mt-1 mb-0 list-disc space-y-0.5 pl-4 font-mono text-[11px]">
                {parsed.invalid.slice(0, 5).map((item) => (
                  <li key={`${item.line}-${item.raw}`}>
                    第 {item.line} 行「{item.raw}」：{item.reason}
                  </li>
                ))}
                {parsed.invalid.length > 5 && (
                  <li>另有 {parsed.invalid.length - 5} 条格式错误未展开</li>
                )}
              </ul>
            </div>
          )}
        </div>

        <div className="flex flex-col gap-2">
          <Label>生效服务器范围</Label>
          <SegmentedControl
            value={scope}
            onChange={setScope}
            items={[
              { value: 'all', label: '全部服务器' },
              { value: 'selected', label: '指定服务器' },
            ]}
          />
          {scope === 'selected' && (
            <div className="flex flex-wrap gap-2 rounded-[8px] border border-border bg-muted/30 p-3">
              {nodes.length === 0 ? (
                <span className="text-[12px] text-muted-foreground">暂无可用服务器</span>
              ) : (
                nodes.map((n) => {
                  const checked = selectedNodeIds.includes(n.id)
                  return (
                    <label
                      key={n.id}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-[12px] text-foreground transition-colors hover:bg-accent"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleNode(n.id)}
                        className="size-3.5 accent-primary"
                      />
                      <span>{n.name}</span>
                      {!n.online && (
                        <span className="text-[11px] text-muted-foreground">（离线）</span>
                      )}
                    </label>
                  )
                })
              )}
              {selectedNodeIds.length === 0 && nodes.length > 0 && (
                <p className="m-0 w-full text-[11px] text-destructive">请至少选择一台服务器</p>
              )}
            </div>
          )}
        </div>

        <div className="flex flex-col gap-2">
          <Label>屏蔽时长</Label>
          <div className="flex flex-wrap gap-1.5">
            {DURATION_PRESETS.map((p) => {
              const active = durationPreset === p.value
              return (
                <Button
                  key={p.value}
                  type="button"
                  size="xs"
                  variant={active ? 'default' : 'outline'}
                  onClick={() => setDurationPreset(p.value)}
                >
                  {p.label}
                </Button>
              )
            })}
          </div>
          {durationPreset === 'custom' && (
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                step={1}
                value={customMinutes}
                onChange={(e) => setCustomMinutes(e.target.value)}
                className="w-[160px]"
                aria-label="自定义屏蔽分钟数"
              />
              <span className="text-[12px] text-muted-foreground">分钟（正整数）</span>
            </div>
          )}
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="ipblock-remark">备注（可选）</Label>
          <Input
            id="ipblock-remark"
            value={remark}
            onChange={(e) => setRemark(e.target.value)}
            placeholder="例如：恶意扫描 / 异常暴力探测"
            maxLength={200}
          />
        </div>

        {(submitBanner || serverErrors.length > 0) && (
          <div className="rounded-[8px] border border-destructive/30 bg-destructive-soft px-3.5 py-2.5 text-[12px] text-destructive">
            {submitBanner && <div className="font-medium">{submitBanner}</div>}
            {serverErrors.length > 0 && (
              <ul className="mt-1.5 mb-0 list-disc space-y-1 pl-4 text-[12px]">
                {serverErrors.map((err, idx) => (
                  <li key={`${err.prefix}-${idx}`}>
                    <span className="font-mono font-semibold">{err.prefix}</span>
                    {err.code === 'protected_ip' ? '（受保护地址）' : ''}：{err.message}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </Dialog>
  )
}
