import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { ChevronDown, ChevronRight, Eye, Loader2, Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  DEFAULT_EXT_SOURCE_OPTIONS,
  useCreatePortalExtSource,
  usePortalExtSourceDetail,
  usePreviewPortalExtSource,
  useUpdatePortalExtSource,
  type ExtNodePreviewItem,
  type ExtRenameRule,
  type ExtSourceKind,
  type ExtUAMode,
  type PortalExtLimits,
  type UpsertExtSourceRequest,
} from '@/api/extSources'
import { ApiError } from '@/api/http'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'
import { ExtSourceNodesTable } from './ExtSourceNodesTable'

const MAX_RENAME_RULES = 20

const UA_MODE_OPTIONS = [
  { value: 'default', label: '默认（ZProxy-ExtSub/1.0）' },
  { value: 'clash', label: '伪装 Clash UA（clash.meta）' },
]

const UDP_OVERRIDE_OPTIONS = [
  { value: 'keep', label: '保持节点原设置' },
  { value: 'true', label: '强制开启 UDP' },
  { value: 'false', label: '强制关闭 UDP' },
]

interface FormState {
  kind: ExtSourceKind
  name: string
  url: string
  content: string
  enabled: boolean
  uaMode: ExtUAMode
  refreshIntervalMin: number
  prefix: string
  suffix: string
  includeRegex: string
  excludeRegex: string
  renameRules: ExtRenameRule[]
  dedupe: boolean
  udpOverride: 'keep' | 'true' | 'false'
}

function makeDefaultForm(minRefreshMin: number, defaultRefreshMin: number): FormState {
  return {
    kind: 'url',
    name: '',
    url: '',
    content: '',
    enabled: true,
    uaMode: 'default',
    refreshIntervalMin: Math.max(defaultRefreshMin, minRefreshMin),
    prefix: '',
    suffix: '',
    includeRegex: '',
    excludeRegex: '',
    renameRules: [],
    dedupe: false,
    udpOverride: 'keep',
  }
}

function formatByteLimit(bytes: number): string {
  const b = Math.max(1, bytes || 2 * 1024 * 1024)
  if (b >= 1024 * 1024) {
    const mib = b / (1024 * 1024)
    return `${Number.isInteger(mib) ? mib : mib.toFixed(2)} MiB`
  }
  if (b >= 1024) {
    const kib = b / 1024
    return `${Number.isInteger(kib) ? kib : kib.toFixed(1)} KiB`
  }
  return `${b} 字节`
}

function mapExtError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    if (err.status === 429) {
      return err.message || '操作过于频繁，请稍后再试'
    }
    if (err.status === 403) {
      return err.message || '外部订阅功能未开启或当前账号无权限'
    }
    return err.message || fallback
  }
  return err instanceof Error ? err.message : fallback
}

export function ExtSourceFormDialog({
  open,
  onOpenChange,
  editingId,
  limits,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  editingId: number | null
  limits: PortalExtLimits
}) {
  const isEdit = editingId !== null && editingId > 0
  const detailQ = usePortalExtSourceDetail(editingId, open && isEdit)
  const createMut = useCreatePortalExtSource()
  const updateMut = useUpdatePortalExtSource()
  const previewMut = usePreviewPortalExtSource()

  const minRefreshMin = Math.max(1, limits.min_refresh_min || 30)
  const defaultRefreshMin = Math.max(minRefreshMin, limits.default_refresh_min || 360)
  const [form, setForm] = useState<FormState>(() => makeDefaultForm(minRefreshMin, defaultRefreshMin))
  const [initialSnapshot, setInitialSnapshot] = useState<string>('')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [formErr, setFormErr] = useState('')
  const [previewNodes, setPreviewNodes] = useState<ExtNodePreviewItem[] | null>(null)
  const [previewErr, setPreviewErr] = useState('')

  useEffect(() => {
    if (!open) return
    setFormErr('')
    setPreviewNodes(null)
    setPreviewErr('')
    if (!isEdit) {
      const def = makeDefaultForm(minRefreshMin, defaultRefreshMin)
      setForm(def)
      setInitialSnapshot(JSON.stringify(def))
      setAdvancedOpen(false)
    }
  }, [open, isEdit, minRefreshMin, defaultRefreshMin])

  useEffect(() => {
    if (!open || !isEdit || !detailQ.data) return
    const d = detailQ.data
    const opts = d.options ?? DEFAULT_EXT_SOURCE_OPTIONS
    const loaded: FormState = {
      kind: d.kind,
      name: d.name,
      url: d.url ?? '',
      content: d.content ?? '',
      enabled: d.enabled,
      uaMode: d.ua_mode ?? 'default',
      refreshIntervalMin: Math.max(minRefreshMin, d.refresh_interval_min || 360),
      prefix: opts.prefix ?? '',
      suffix: opts.suffix ?? '',
      includeRegex: opts.include_regex ?? '',
      excludeRegex: opts.exclude_regex ?? '',
      renameRules: (opts.rename_rules ?? []).map((r) => ({ pattern: r.pattern, replace: r.replace })),
      dedupe: Boolean(opts.dedupe),
      udpOverride:
        opts.udp_override === true ? 'true' : opts.udp_override === false ? 'false' : 'keep',
    }
    setForm(loaded)
    setInitialSnapshot(JSON.stringify(loaded))
    const hasAdvanced = Boolean(
      loaded.prefix ||
        loaded.suffix ||
        loaded.includeRegex ||
        loaded.excludeRegex ||
        loaded.renameRules.length > 0 ||
        loaded.dedupe ||
        loaded.udpOverride !== 'keep',
    )
    setAdvancedOpen(hasAdvanced)
  }, [open, isEdit, detailQ.data, minRefreshMin])

  const isDirty = useMemo(() => {
    if (!open || !initialSnapshot) return false
    return JSON.stringify(form) !== initialSnapshot
  }, [open, form, initialSnapshot])

  const buildPayload = (): UpsertExtSourceRequest | null => {
    const trimmedName = form.name.trim()
    if (!trimmedName) {
      setFormErr('请填写来源名称')
      return null
    }
    if (form.kind === 'url') {
      const u = form.url.trim()
      if (!u) {
        setFormErr('请填写订阅链接 URL')
        return null
      }
      if (!/^https?:\/\//i.test(u)) {
        setFormErr('订阅链接仅支持 http:// 或 https://')
        return null
      }
    } else {
      if (!form.content.trim() && !(isEdit && detailQ.data?.removed_count && detailQ.data.content === form.content)) {
        setFormErr('请粘贴至少一条节点 URI 或配置片段')
        return null
      }
      const byteLen = new TextEncoder().encode(form.content).length
      const maxBytes = limits.max_bytes || 2 * 1024 * 1024
      if (byteLen > maxBytes) {
        setFormErr(`节点内容已达 ${formatByteLimit(byteLen)}，超过上限 ${formatByteLimit(maxBytes)}`)
        return null
      }
    }
    const refreshMin = Math.max(minRefreshMin, Math.floor(Number(form.refreshIntervalMin) || minRefreshMin))
    const cleanedRules = form.renameRules
      .map((r) => ({ pattern: r.pattern.trim(), replace: r.replace }))
      .filter((r) => r.pattern.length > 0)

    return {
      kind: form.kind,
      name: trimmedName,
      ...(form.kind === 'url' ? { url: form.url.trim() } : { content: form.content }),
      enabled: form.enabled,
      refresh_interval_min: refreshMin,
      ua_mode: form.uaMode,
      options: {
        prefix: form.prefix,
        suffix: form.suffix,
        include_regex: form.includeRegex.trim(),
        exclude_regex: form.excludeRegex.trim(),
        rename_rules: cleanedRules,
        dedupe: form.dedupe,
        udp_override:
          form.udpOverride === 'true' ? true : form.udpOverride === 'false' ? false : null,
      },
    }
  }

  const handlePreview = async () => {
    setFormErr('')
    setPreviewErr('')
    const payload = buildPayload()
    if (!payload) return
    try {
      const nodes = await previewMut.mutateAsync(payload)
      setPreviewNodes(nodes)
    } catch (err) {
      setPreviewErr(mapExtError(err, '预览解析失败'))
    }
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setFormErr('')
    const payload = buildPayload()
    if (!payload) return
    try {
      if (isEdit && editingId) {
        const saved = await updateMut.mutateAsync({ id: editingId, body: payload })
        if (saved.last_status === 'error') {
          toast.error(`来源已保存，但解析失败：${saved.last_error || '请检查节点内容'}`)
        } else if (form.kind === 'manual') {
          toast.success(
            saved.skipped_count > 0
              ? `来源已更新：识别 ${saved.node_count} 个，跳过 ${saved.skipped_count} 行`
              : `来源已更新：识别 ${saved.node_count} 个，跳过 0 行`,
          )
        } else {
          toast.success('外部订阅来源已更新')
        }
      } else {
        const saved = await createMut.mutateAsync(payload)
        if (saved.last_status === 'error') {
          toast.error(`来源已保存，但解析失败：${saved.last_error || '请检查节点内容'}`)
        } else if (form.kind === 'manual') {
          toast.success(
            saved.skipped_count > 0
              ? `来源已保存：识别 ${saved.node_count} 个，跳过 ${saved.skipped_count} 行`
              : `来源已保存：识别 ${saved.node_count} 个，跳过 0 行`,
          )
        } else {
          toast.success('已添加外部订阅，正在后台拉取节点')
        }
      }
      onOpenChange(false)
    } catch (err) {
      setFormErr(mapExtError(err, isEdit ? '保存失败' : '添加失败'))
    }
  }

  const busy = createMut.isPending || updateMut.isPending

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      wide
      dirty={isDirty}
      closeable={!busy}
      title={isEdit ? '编辑外部来源' : '添加外部来源'}
      description={isEdit && detailQ.data?.removed_count
        ? '更换来源链接、类型或改写手动内容会清空已移除列表。请先恢复需要保留的节点。'
        : '支持导入远程订阅链接或手动粘贴节点，保存后可按选项过滤、重命名并合并到你的个人订阅'}
      footer={({ requestClose }) => (
        <>
          <Button
            type="button"
            variant="outline"
            onClick={() => void handlePreview()}
            disabled={busy || previewMut.isPending || (isEdit && detailQ.isLoading)}
          >
            {previewMut.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <Eye className="size-3.5" />}
            预览解析结果
          </Button>
          <div className="flex-1" />
          <Button type="button" variant="outline" onClick={requestClose} disabled={busy}>
            取消
          </Button>
          <Button
            variant="default"
            type="submit"
            form="ext-source-form"
            disabled={busy || (isEdit && detailQ.isLoading)}
          >
            {busy && <Loader2 className="size-3.5 animate-spin" />}
            {isEdit ? '保存修改' : '添加来源'}
          </Button>
        </>
      )}
    >
      {isEdit && detailQ.isLoading ? (
        <div className="flex flex-col gap-3 py-2">
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-9 w-full" />
          <Skeleton className="h-24 w-full" />
        </div>
      ) : (
        <form id="ext-source-form" onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          {formErr && (
            <div className="rounded-[8px] border border-destructive/40 bg-destructive/10 px-3 py-2 text-[12.5px] text-destructive">
              {formErr}
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <Label>来源类型</Label>
            <SegmentedControl
              value={form.kind}
              onChange={(next) => {
                setForm((f) => ({ ...f, kind: next }))
                setPreviewNodes(null)
                setPreviewErr('')
              }}
              items={[
                { value: 'url', label: '订阅链接' },
                { value: 'manual', label: '手动粘贴节点' },
              ]}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ext-src-name">来源名称</Label>
              <Input
                id="ext-src-name"
                value={form.name}
                onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
                placeholder="例如：我的备用机场 / 自建节点"
                maxLength={64}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label>状态</Label>
              <div
                data-ext-toggle-box="enabled"
                className="flex h-[36px] items-center justify-between gap-3 rounded-[6px] border border-border-strong bg-card px-2.5 sm:h-[34px]"
              >
                <span className="text-[13px] font-medium text-foreground">启用</span>
                <Switch
                  checked={form.enabled}
                  onChange={(v) => setForm((f) => ({ ...f, enabled: v }))}
                  ariaLabel="启用该来源"
                />
              </div>
              <span className="text-[11.5px] text-muted-foreground">关闭后不参与订阅合并</span>
            </div>
          </div>

          {form.kind === 'url' ? (
            <>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ext-src-url">订阅链接 URL</Label>
                <Input
                  id="ext-src-url"
                  type="url"
                  value={form.url}
                  onChange={(e) => setForm((f) => ({ ...f, url: e.target.value }))}
                  placeholder="https://example.com/sub?token=..."
                  className="tabular-mono"
                />
                <p className="m-0 text-[11.5px] text-muted-foreground">
                  仅支持 http/https 公网地址，链接加密存储且管理员仅可见主机名。单次响应上限{' '}
                  {formatByteLimit(limits.max_bytes || 2 * 1024 * 1024)}。
                </p>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <Label>拉取 UA 模式</Label>
                  <Select
                    value={form.uaMode}
                    onChange={(v) => setForm((f) => ({ ...f, uaMode: v as ExtUAMode }))}
                    options={UA_MODE_OPTIONS}
                    ariaLabel="拉取 UA 模式"
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="ext-src-refresh">自动刷新间隔（分钟）</Label>
                  <Input
                    id="ext-src-refresh"
                    type="number"
                    min={minRefreshMin}
                    max={10080}
                    value={form.refreshIntervalMin}
                    onChange={(e) =>
                      setForm((f) => ({ ...f, refreshIntervalMin: Number(e.target.value) || minRefreshMin }))
                    }
                  />
                  <span className="text-[11.5px] text-muted-foreground">
                    最小 {minRefreshMin} 分钟，默认 360 分钟（6 小时）
                  </span>
                </div>
              </div>
            </>
          ) : (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ext-src-content">节点内容</Label>
              <textarea
                id="ext-src-content"
                rows={6}
                value={form.content}
                onChange={(e) => setForm((f) => ({ ...f, content: e.target.value }))}
                placeholder={
                  '支持混合粘贴代理 URI、Surge/Loon 节点行（含 [Proxy] 段）、Base64、Clash YAML 或 sing-box JSON，例如：\nDemo = snell, 203.0.113.9, 50004, psk=example-psk, version=5\ntrojan://example-pass@203.0.113.10:443#Demo-Trojan'
                }
                className="tabular-mono min-h-[132px] w-full rounded-[6px] border border-border-strong bg-card px-2.5 py-2 text-[12.5px] text-foreground outline-none transition-colors placeholder:text-muted-subtle focus:border-primary focus:ring-2 focus:ring-primary/20"
              />
              <p className="m-0 text-[11.5px] text-muted-foreground">
                支持 URI 与 Surge/Loon 节点行混合粘贴及 # / ; / // 注释；单次内容上限{' '}
                {formatByteLimit(limits.max_bytes || 2 * 1024 * 1024)}（UTF-8 字节计）。
              </p>
            </div>
          )}

          {/* 高级处理选项 */}
          <div className="rounded-[10px] border border-border bg-muted/20">
            <button
              type="button"
              onClick={() => setAdvancedOpen((v) => !v)}
              className="flex w-full items-center justify-between px-3.5 py-2.5 text-left text-[13px] font-semibold text-foreground cursor-pointer"
            >
              <span>高级处理选项（过滤、重命名、前后缀与去重）</span>
              {advancedOpen ? (
                <ChevronDown className="size-4 text-muted-foreground" />
              ) : (
                <ChevronRight className="size-4 text-muted-foreground" />
              )}
            </button>

            {advancedOpen && (
              <div className="flex flex-col gap-3.5 border-t border-border px-3.5 py-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="ext-opt-inc">包含正则（include_regex）</Label>
                    <Input
                      id="ext-opt-inc"
                      value={form.includeRegex}
                      onChange={(e) => setForm((f) => ({ ...f, includeRegex: e.target.value }))}
                      placeholder="例如：香港|日本|新加坡"
                      maxLength={512}
                      className="tabular-mono"
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="ext-opt-exc">排除正则（exclude_regex）</Label>
                    <Input
                      id="ext-opt-exc"
                      value={form.excludeRegex}
                      onChange={(e) => setForm((f) => ({ ...f, excludeRegex: e.target.value }))}
                      placeholder="例如：剩余流量|到期|官网"
                      maxLength={512}
                      className="tabular-mono"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="ext-opt-prefix">节点名前缀</Label>
                    <Input
                      id="ext-opt-prefix"
                      value={form.prefix}
                      onChange={(e) => setForm((f) => ({ ...f, prefix: e.target.value }))}
                      placeholder="例如：[备用] "
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="ext-opt-suffix">节点名后缀</Label>
                    <Input
                      id="ext-opt-suffix"
                      value={form.suffix}
                      onChange={(e) => setForm((f) => ({ ...f, suffix: e.target.value }))}
                      placeholder="例如： | 外部"
                    />
                  </div>
                </div>

                <div className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <Label>重命名规则（最多 {MAX_RENAME_RULES} 条，按顺序匹配替换）</Label>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={form.renameRules.length >= MAX_RENAME_RULES}
                      onClick={() =>
                        setForm((f) => ({
                          ...f,
                          renameRules: [...f.renameRules, { pattern: '', replace: '' }],
                        }))
                      }
                    >
                      <Plus className="size-3.5" />
                      添加规则
                    </Button>
                  </div>
                  {form.renameRules.length === 0 ? (
                    <div className="text-[12px] text-muted-foreground">暂无重命名规则</div>
                  ) : (
                    <div className="flex flex-col gap-2">
                      {form.renameRules.map((rule, idx) => (
                        <div key={idx} className="flex items-center gap-2">
                          <Input
                            value={rule.pattern}
                            onChange={(e) =>
                              setForm((f) => ({
                                ...f,
                                renameRules: f.renameRules.map((r, i) =>
                                  i === idx ? { ...r, pattern: e.target.value } : r,
                                ),
                              }))
                            }
                            placeholder="正则匹配模式"
                            className="tabular-mono flex-1"
                          />
                          <Input
                            value={rule.replace}
                            onChange={(e) =>
                              setForm((f) => ({
                                ...f,
                                renameRules: f.renameRules.map((r, i) =>
                                  i === idx ? { ...r, replace: e.target.value } : r,
                                ),
                              }))
                            }
                            placeholder="替换为（可留空）"
                            className="tabular-mono flex-1"
                          />
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            aria-label="删除重命名规则"
                            onClick={() =>
                              setForm((f) => ({
                                ...f,
                                renameRules: f.renameRules.filter((_, i) => i !== idx),
                              }))
                            }
                          >
                            <Trash2 className="size-3.5 text-muted-foreground" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="flex flex-col gap-1.5">
                    <Label>节点去重</Label>
                    <div className="flex h-[36px] items-center justify-between gap-3 rounded-[6px] border border-border-strong bg-card px-2.5 sm:h-[34px]">
                      <span className="text-[13px] font-medium text-foreground">开启去重</span>
                      <Switch
                        checked={form.dedupe}
                        onChange={(v) => setForm((f) => ({ ...f, dedupe: v }))}
                        ariaLabel="节点去重"
                      />
                    </div>
                    <span className="text-[11.5px] text-muted-foreground">按协议+地址+端口+凭据去重</span>
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <Label>UDP 转发覆盖</Label>
                    <Select
                      value={form.udpOverride}
                      onChange={(v) =>
                        setForm((f) => ({ ...f, udpOverride: v as 'keep' | 'true' | 'false' }))
                      }
                      options={UDP_OVERRIDE_OPTIONS}
                      ariaLabel="UDP 转发覆盖"
                    />
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* 内嵌预览结果区 */}
          {(previewErr || previewNodes !== null) && (
            <div className="flex flex-col gap-2 rounded-[10px] border border-border bg-card p-3.5">
              <div className="text-[13px] font-semibold text-foreground">解析预览结果</div>
              {previewErr ? (
                <div className="rounded-[6px] border border-destructive/40 bg-destructive/10 px-3 py-2 text-[12.5px] text-destructive">
                  {previewErr}
                </div>
              ) : (
                <ExtSourceNodesTable nodes={previewNodes ?? []} maxHeightClass="max-h-[260px]" />
              )}
            </div>
          )}
        </form>
      )}
    </Dialog>
  )
}
