import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, CheckCircle2, Eye, Search, X } from 'lucide-react'
import { toast } from 'sonner'
import {
  lookupIPListASNsByNumbers,
  useCreateIPList,
  useIPListASNs,
  useIPListCountries,
  usePreviewIPList,
  useUpdateIPList,
  type IPListASNItem,
  type IPListItem,
  type IPListPreviewResponse,
  type SaveIPListPayload,
} from '@/api/ipLists'
import { useNodes } from '@/api/nodes'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { SwitchField } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'
import { countryFlag } from '@/lib/ipgeo'

const COMMON_COUNTRY_ORDER = [
  'CN',
  'HK',
  'MO',
  'TW',
  'JP',
  'KR',
  'SG',
  'US',
  'GB',
  'DE',
  'FR',
  'CA',
  'AU',
  'RU',
  'IN',
]
const COMMON_COUNTRY_RANK = new Map(COMMON_COUNTRY_ORDER.map((c, idx) => [c, idx]))

const URL_PRESETS = [
  {
    name: 'Spamhaus DROP',
    url: 'https://www.spamhaus.org/drop/drop.txt',
  },
  {
    name: 'FireHOL Level 1',
    url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset',
  },
]

export interface IPListFormDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  editing: IPListItem | null
  initialKind?: 'country' | 'asn' | 'url'
  initialASNs?: IPListASNItem[]
  initialName?: string
}

function parseASNNumbers(text: string): { nums: number[]; invalidTokens: string[] } {
  const tokens = text
    .split(/[\s,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const nums: number[] = []
  const seen = new Set<number>()
  const invalidTokens: string[] = []
  for (const tok of tokens) {
    const m = tok.match(/^(?:as)?(\d+)$/i)
    if (!m) {
      invalidTokens.push(tok)
      continue
    }
    const n = Number(m[1])
    if (!Number.isInteger(n) || n <= 0 || n > 4294967295) {
      invalidTokens.push(tok)
      continue
    }
    if (!seen.has(n)) {
      seen.add(n)
      nums.push(n)
    }
  }
  return { nums, invalidTokens }
}

export function IPListFormDialog({
  open,
  onOpenChange,
  editing,
  initialKind,
  initialASNs,
  initialName,
}: IPListFormDialogProps) {
  const nodesQ = useNodes()
  const countriesQ = useIPListCountries(open)
  const createM = useCreateIPList()
  const updateM = useUpdateIPList()
  const previewM = usePreviewIPList()

  const [kind, setKind] = useState<'country' | 'asn' | 'url'>('country')
  const [name, setName] = useState('')
  const [countryCodes, setCountryCodes] = useState<string[]>([])
  const [countrySearch, setCountrySearch] = useState('')
  const [selectedASNs, setSelectedASNs] = useState<IPListASNItem[]>([])
  const [asnSearch, setAsnSearch] = useState('')
  const [asnBatchText, setAsnBatchText] = useState('')
  const [asnBatchLoading, setAsnBatchLoading] = useState(false)
  const [asnBatchNotice, setAsnBatchNotice] = useState('')
  const [url, setUrl] = useState('')
  const [refreshHours, setRefreshHours] = useState('24')
  const [action, setAction] = useState<'block' | 'observe'>('block')
  const [enabled, setEnabled] = useState(true)
  const [scope, setScope] = useState<'all' | 'selected'>('all')
  const [selectedNodeIds, setSelectedNodeIds] = useState<number[]>([])
  const [preview, setPreview] = useState<IPListPreviewResponse | null>(null)

  const asnsQ = useIPListASNs(asnSearch, open && kind === 'asn' && asnSearch.trim().length > 0)

  const { dirty: isDirty, rebaseline } = useModalDirty(open, {
    kind: editing ? kind : '',
    name,
    countryCodes: [...countryCodes].sort(),
    selectedASNs: selectedASNs.map((a) => a.asn).sort((a, b) => a - b),
    url,
    refreshHours,
    action,
    enabled,
    scope,
    selectedNodeIds: [...selectedNodeIds].sort((a, b) => a - b),
  })
  const initKeyRef = useRef<string | null>(null)
  const editingId = editing?.id ?? null

  useEffect(() => {
    if (!open) {
      initKeyRef.current = null
      return
    }
    const key = editingId === null ? 'new' : `edit:${editingId}`
    if (initKeyRef.current === key) return
    initKeyRef.current = key
    if (editing) {
      setKind(editing.kind)
      setName(editing.name)
      setCountryCodes(editing.country_codes ?? [])
      setSelectedASNs(editing.asns ?? [])
      setUrl(editing.url ?? '')
      setRefreshHours(String(editing.refresh_hours || 24))
      setAction(editing.action)
      setEnabled(editing.enabled)
      const nids = editing.node_ids ?? []
      setScope(editing.all_nodes ? 'all' : 'selected')
      setSelectedNodeIds(nids)
    } else {
      setKind(initialKind ?? 'country')
      setName(initialName ?? '')
      setCountryCodes([])
      setSelectedASNs(initialASNs ?? [])
      setUrl('')
      setRefreshHours('24')
      setAction('block')
      setEnabled(true)
      setScope('all')
      setSelectedNodeIds([])
    }
    setCountrySearch('')
    setAsnSearch('')
    setAsnBatchText('')
    setAsnBatchNotice('')
    setPreview(null)
    rebaseline()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, editingId, rebaseline])

  const invalidatePreview = () => {
    if (preview) setPreview(null)
  }

  const countries = useMemo(() => {
    const raw = [...(countriesQ.data ?? [])]
    raw.sort((a, b) => {
      const ra = COMMON_COUNTRY_RANK.get(a.code.toUpperCase())
      const rb = COMMON_COUNTRY_RANK.get(b.code.toUpperCase())
      if (ra !== undefined && rb !== undefined) return ra - rb
      if (ra !== undefined) return -1
      if (rb !== undefined) return 1
      return a.name.localeCompare(b.name, 'zh-Hans-CN-u-co-pinyin')
    })
    return raw
  }, [countriesQ.data])
  const countryNameMap = useMemo(() => {
    const m = new Map<string, string>()
    for (const c of countries) m.set(c.code.toUpperCase(), c.name)
    return m
  }, [countries])

  const filteredCountries = useMemo(() => {
    const q = countrySearch.trim().toLowerCase()
    if (!q) return countries
    return countries.filter(
      (c) => c.name.toLowerCase().includes(q) || c.code.toLowerCase().includes(q),
    )
  }, [countries, countrySearch])

  const nodes = nodesQ.data ?? []
  const parsedRefreshHours = Number(refreshHours.trim())
  const refreshValid =
    kind !== 'url' ||
    (Number.isInteger(parsedRefreshHours) && parsedRefreshHours >= 1 && parsedRefreshHours <= 168)

  const contentValid =
    (kind === 'country' && countryCodes.length > 0) ||
    (kind === 'asn' && selectedASNs.length > 0) ||
    (kind === 'url' && /^https?:\/\/.+/i.test(url.trim()) && refreshValid)

  const formValid =
    Boolean(name.trim()) &&
    contentValid &&
    (scope === 'all' || selectedNodeIds.length > 0)

  const buildPayload = (): SaveIPListPayload => ({
    name: name.trim(),
    kind,
    country_codes: kind === 'country' ? countryCodes : undefined,
    asns: kind === 'asn' ? selectedASNs.map((a) => a.asn) : undefined,
    url: kind === 'url' ? url.trim() : undefined,
    refresh_hours: kind === 'url' ? parsedRefreshHours : undefined,
    action,
    enabled,
    node_ids: scope === 'all' ? [] : selectedNodeIds,
  })

  const handlePreview = async () => {
    if (!formValid) return
    try {
      const res = await previewM.mutateAsync(buildPayload())
      setPreview(res)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '预览名单失败')
    }
  }

  const handleSave = async () => {
    if (!formValid || !preview) return
    const payload = buildPayload()
    try {
      if (editing) {
        await updateM.mutateAsync({ id: editing.id, data: payload })
        toast.success(`已更新名单「${payload.name}」`)
      } else {
        await createM.mutateAsync(payload)
        toast.success(`已创建名单「${payload.name}」`)
      }
      onOpenChange(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存名单失败')
    }
  }

  const toggleCountry = (code: string) => {
    const upper = code.toUpperCase()
    setCountryCodes((prev) =>
      prev.includes(upper) ? prev.filter((x) => x !== upper) : [...prev, upper],
    )
    invalidatePreview()
  }

  const toggleASN = (item: IPListASNItem) => {
    setSelectedASNs((prev) =>
      prev.some((x) => x.asn === item.asn)
        ? prev.filter((x) => x.asn !== item.asn)
        : [...prev, item],
    )
    invalidatePreview()
  }

  const handleBatchParseASNs = async () => {
    const { nums, invalidTokens } = parseASNNumbers(asnBatchText)
    if (nums.length === 0 && invalidTokens.length === 0) return
    if (nums.length === 0) {
      setAsnBatchNotice(`格式无效，未能识别 ASN 编号：${invalidTokens.join('、')}`)
      return
    }
    setAsnBatchLoading(true)
    setAsnBatchNotice('')
    try {
      const found = await lookupIPListASNsByNumbers(nums)
      const validFound = found.filter((a) => a.prefix_count === undefined || a.prefix_count > 0)
      const foundSet = new Set(validFound.map((a) => a.asn))
      const missing = nums.filter((n) => !foundSet.has(n))

      if (validFound.length > 0) {
        setSelectedASNs((prev) => {
          const map = new Map(prev.map((a) => [a.asn, a]))
          for (const item of validFound) map.set(item.asn, item)
          return Array.from(map.values())
        })
        invalidatePreview()
      }

      const msgs: string[] = []
      if (missing.length > 0) {
        msgs.push(`没有查到对应的 IP 段（未加入）：${missing.map((n) => `AS${n}`).join('、')}`)
      }
      if (invalidTokens.length > 0) {
        msgs.push(`格式无效：${invalidTokens.join('、')}`)
      }
      if (msgs.length > 0) {
        setAsnBatchNotice(msgs.join('；'))
      } else {
        setAsnBatchText('')
        toast.success(`已识别并添加 ${validFound.length} 个 ASN`)
      }
    } catch (err) {
      setAsnBatchNotice(err instanceof Error ? err.message : '查询 ASN 失败')
    } finally {
      setAsnBatchLoading(false)
    }
  }

  const toggleNode = (id: number) => {
    setSelectedNodeIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    )
    invalidatePreview()
  }

  const saving = createM.isPending || updateM.isPending
  const hasImpact = Boolean(
    preview && (preview.online_ips > 0 || preview.users.length > 0 || preview.user_total > 0),
  )

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!saving && !previewM.isPending) onOpenChange(next)
      }}
      dirty={isDirty}
      closeable={!saving && !previewM.isPending}
      title={editing ? '编辑 IP 名单' : '新建 IP 名单'}
      description="按国家/地区、运营商或订阅链接成批屏蔽来源 IP，保存前需先预览条数与用户影响。"
      wide
      footer={({ requestClose }) => (
        <div className="flex w-full flex-col gap-3">
          {preview && (
            <div
              className={
                hasImpact
                  ? 'flex max-h-[180px] flex-col gap-1.5 overflow-y-auto rounded-[10px] border border-warning-border bg-warning-soft px-3.5 py-2.5 text-[12px] text-warning'
                  : 'flex max-h-[180px] flex-col gap-1 overflow-y-auto rounded-[10px] border border-success/30 bg-success-soft px-3.5 py-2.5 text-[12px] text-success'
              }
            >
              <div className="flex items-center gap-2 font-semibold">
                {hasImpact ? (
                  <>
                    <AlertTriangle className="size-4 shrink-0" />
                    <span>会影响这些用户，请再次确认</span>
                  </>
                ) : (
                  <>
                    <CheckCircle2 className="size-4 shrink-0" />
                    <span>预览通过，未命中当前在线或近期活跃用户</span>
                  </>
                )}
              </div>
              <div className="tabular-mono">
                合并后共 {preview.prefix_count_v4 + preview.prefix_count_v6} 条（IPv4{' '}
                {preview.prefix_count_v4} 条 / IPv6 {preview.prefix_count_v6} 条）
              </div>
              {hasImpact && (
                <div className="flex flex-col gap-0.5">
                  {preview.online_ips > 0 && (
                    <div>当前在线 IP 中有 {preview.online_ips} 个落在该名单内</div>
                  )}
                  {(preview.users.length > 0 || preview.user_total > 0) && (
                    <div>
                      近 30 天使用过名单内 IP 的用户（共 {preview.user_total || preview.users.length}{' '}
                      人）：{preview.users.map((u) => u.name).join('、')}
                      {preview.user_total > preview.users.length ? ' 等' : ''}
                    </div>
                  )}
                </div>
              )}
              {preview.samples.length > 0 && (
                <div className="font-mono text-[11px] opacity-85">
                  样例：{preview.samples.slice(0, 5).join('、')}
                </div>
              )}
            </div>
          )}
          <div className="flex items-center justify-end gap-2">
            <Button
              variant="outline"
              onClick={requestClose}
              disabled={saving || previewM.isPending}
            >
              取消
            </Button>
            {!preview ? (
              <Button
                variant="default"
                onClick={() => void handlePreview()}
                disabled={!formValid || previewM.isPending}
              >
                <Eye className="size-3.5" />
                {previewM.isPending ? '正在预览…' : '预览影响'}
              </Button>
            ) : (
              <Button
                variant={hasImpact && action === 'block' ? 'destructive' : 'default'}
                onClick={() => void handleSave()}
                disabled={!formValid || saving}
              >
                {saving
                  ? '保存中…'
                  : hasImpact && action === 'block'
                    ? '已知晓影响，确认保存'
                    : '确认保存'}
              </Button>
            )}
          </div>
        </div>
      )}
    >
      <div className="flex flex-col gap-4">
        <div className="flex flex-col gap-1.5">
          <Label>名单类型</Label>
          <SegmentedControl
            value={kind}
            onChange={(v) => {
              if (editing) return
              setKind(v)
              invalidatePreview()
            }}
            items={[
              { value: 'country', label: '国家 / 地区' },
              { value: 'asn', label: 'ASN / 运营商' },
              { value: 'url', label: '订阅链接' },
            ]}
          />
          {editing && (
            <span className="text-[11px] text-muted-foreground">编辑时不支持切换名单类型</span>
          )}
        </div>

        <div className="flex flex-col gap-1.5">
          <Label htmlFor="iplist-name">名单名称</Label>
          <Input
            id="iplist-name"
            value={name}
            onChange={(e) => {
              setName(e.target.value)
              invalidatePreview()
            }}
            placeholder="例如：屏蔽指定地区 / Spamhaus DROP"
            maxLength={80}
          />
        </div>

        {kind === 'country' && (
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <Label>选择国家 / 地区（已选 {countryCodes.length} 个）</Label>
              {countryCodes.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setCountryCodes([])
                    invalidatePreview()
                  }}
                  className="cursor-pointer text-[11px] text-muted-foreground hover:text-foreground"
                >
                  清空已选
                </button>
              )}
            </div>
            {countryCodes.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {countryCodes.map((code) => (
                  <Badge key={code} variant="info" className="gap-1 pr-1">
                    <span>
                      {countryFlag(code)} {countryNameMap.get(code) ?? code}
                    </span>
                    <button
                      type="button"
                      onClick={() => toggleCountry(code)}
                      aria-label={`移除 ${code}`}
                      className="cursor-pointer rounded-full p-0.5 hover:bg-black/10"
                    >
                      <X className="size-3" />
                    </button>
                  </Badge>
                ))}
              </div>
            )}
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={countrySearch}
                onChange={(e) => setCountrySearch(e.target.value)}
                placeholder="搜索国家/地区名称或代码（如 CN、HK、US）"
                className="pl-8"
              />
            </div>
            <div className="grid max-h-[180px] grid-cols-2 gap-1.5 overflow-y-auto rounded-[8px] border border-border bg-muted/25 p-2 sm:grid-cols-3">
              {countriesQ.isLoading ? (
                <span className="col-span-full py-4 text-center text-[12px] text-muted-foreground">
                  正在加载国家/地区列表…
                </span>
              ) : filteredCountries.length === 0 ? (
                <span className="col-span-full py-4 text-center text-[12px] text-muted-foreground">
                  没有匹配的国家或地区
                </span>
              ) : (
                filteredCountries.map((c) => {
                  const upper = c.code.toUpperCase()
                  const checked = countryCodes.includes(upper)
                  return (
                    <label
                      key={upper}
                      className="flex cursor-pointer items-center gap-1.5 rounded-[6px] border border-border bg-card px-2 py-1.5 text-[12px] hover:bg-accent"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCountry(upper)}
                        className="size-3.5 shrink-0 accent-primary"
                      />
                      <span className="truncate">
                        {countryFlag(upper)} {c.name}
                      </span>
                    </label>
                  )
                })
              )}
            </div>
          </div>
        )}

        {kind === 'asn' && (
          <div className="flex flex-col gap-3">
            <Label>选择 ASN / 运营商（已选 {selectedASNs.length} 个）</Label>
            {selectedASNs.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {selectedASNs.map((a) => (
                  <Badge key={a.asn} variant="info" className="gap-1 pr-1">
                    <span className="font-mono">AS{a.asn}</span>
                    {a.name && <span className="max-w-[160px] truncate">{a.name}</span>}
                    <button
                      type="button"
                      onClick={() => toggleASN(a)}
                      aria-label={`移除 AS${a.asn}`}
                      className="cursor-pointer rounded-full p-0.5 hover:bg-black/10"
                    >
                      <X className="size-3" />
                    </button>
                  </Badge>
                ))}
              </div>
            )}

            <div className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-muted/20 p-2.5">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="iplist-asn-batch" className="text-[12px]">
                  批量粘贴 ASN 编号（支持 AS13335 / 13335，逗号、空格或换行分隔）
                </Label>
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  disabled={asnBatchLoading || !asnBatchText.trim()}
                  onClick={() => void handleBatchParseASNs()}
                >
                  {asnBatchLoading ? '识别中…' : '识别并添加'}
                </Button>
              </div>
              <textarea
                id="iplist-asn-batch"
                rows={2}
                value={asnBatchText}
                onChange={(e) => {
                  setAsnBatchText(e.target.value)
                  if (asnBatchNotice) setAsnBatchNotice('')
                }}
                placeholder="例如：AS13335, 14061 4134"
                className="w-full rounded-[6px] border border-input bg-card px-2.5 py-1.5 font-mono text-[12px] text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none focus:ring-2 focus:ring-ring/20"
              />
              {asnBatchNotice && (
                <p className="m-0 text-[12px] text-warning">{asnBatchNotice}</p>
              )}
            </div>

            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={asnSearch}
                onChange={(e) => setAsnSearch(e.target.value)}
                placeholder="或按名称/编号搜索运营商（如 Cloudflare、4134）"
                className="pl-8"
              />
            </div>
            <div className="flex max-h-[180px] flex-col gap-1 overflow-y-auto rounded-[8px] border border-border bg-muted/25 p-2">
              {!asnSearch.trim() ? (
                <span className="py-4 text-center text-[12px] text-muted-foreground">
                  请输入运营商名称或 ASN 编号进行搜索（如 Cloudflare、13335）
                </span>
              ) : asnsQ.isLoading ? (
                <span className="py-4 text-center text-[12px] text-muted-foreground">
                  正在搜索运营商…
                </span>
              ) : (asnsQ.data ?? []).length === 0 ? (
                <span className="py-4 text-center text-[12px] text-muted-foreground">
                  没有匹配的运营商，请尝试其他名称或编号
                </span>
              ) : (
                (asnsQ.data ?? []).map((a) => {
                  const checked = selectedASNs.some((x) => x.asn === a.asn)
                  return (
                    <label
                      key={a.asn}
                      className="flex cursor-pointer items-center gap-2 rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-[12px] hover:bg-accent"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleASN(a)}
                        className="size-3.5 shrink-0 accent-primary"
                      />
                      <span className="font-mono font-semibold">AS{a.asn}</span>
                      <span className="truncate text-muted-foreground">{a.name || '—'}</span>
                    </label>
                  )
                })
              )}
            </div>
          </div>
        )}

        {kind === 'url' && (
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label htmlFor="iplist-url">订阅链接（http / https）</Label>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-muted-foreground">常用预设：</span>
                  {URL_PRESETS.map((preset) => (
                    <Button
                      key={preset.name}
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => {
                        setUrl(preset.url)
                        if (!name.trim()) setName(preset.name)
                        invalidatePreview()
                      }}
                    >
                      {preset.name}
                    </Button>
                  ))}
                </div>
              </div>
              <Input
                id="iplist-url"
                value={url}
                onChange={(e) => {
                  setUrl(e.target.value)
                  invalidatePreview()
                }}
                placeholder="https://www.spamhaus.org/drop/drop.txt"
                className="font-mono text-[12px]"
              />
              <p className="m-0 text-[11px] text-muted-foreground">
                支持每行一个 IP、CIDR 或区间，自动忽略 # / ; 注释与私网保留段。
              </p>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="iplist-refresh">自动更新间隔（小时，1–168）</Label>
              <Input
                id="iplist-refresh"
                type="number"
                min={1}
                max={168}
                value={refreshHours}
                onChange={(e) => {
                  setRefreshHours(e.target.value)
                  invalidatePreview()
                }}
                className="w-[160px]"
              />
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label>处理方式</Label>
            <SegmentedControl
              value={action}
              onChange={(v) => {
                setAction(v)
                invalidatePreview()
              }}
              items={[
                { value: 'block', label: '拦截' },
                { value: 'observe', label: '仅观察（不拦截）' },
              ]}
            />
          </div>

          <SwitchField
            title="立即启用"
            description="停用后保留名单但不下发生效"
            checked={enabled}
            onChange={(v) => {
              setEnabled(v)
              invalidatePreview()
            }}
          />
        </div>

        <div className="flex flex-col gap-2">
          <Label>生效服务器</Label>
          <SegmentedControl
            value={scope}
            onChange={(v) => {
              setScope(v)
              invalidatePreview()
            }}
            items={[
              { value: 'all', label: '全部服务器' },
              { value: 'selected', label: '指定服务器' },
            ]}
          />
          {scope === 'selected' && (
            <div className="flex flex-wrap gap-2 rounded-[8px] border border-border bg-muted/30 p-3">
              {nodes.map((n) => (
                <label
                  key={n.id}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] border border-border bg-card px-2.5 py-1.5 text-[12px]"
                >
                  <input
                    type="checkbox"
                    checked={selectedNodeIds.includes(n.id)}
                    onChange={() => toggleNode(n.id)}
                    className="size-3.5 accent-primary"
                  />
                  <span>{n.name}</span>
                </label>
              ))}
              {selectedNodeIds.length === 0 && (
                <p className="m-0 w-full text-[11px] text-destructive">请至少选择一台服务器</p>
              )}
            </div>
          )}
        </div>
      </div>
    </Dialog>
  )
}
