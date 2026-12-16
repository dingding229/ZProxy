import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ExternalLink,
  Plus,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import { getBasePath, joinPaths } from '@/api/http'
import { useNodes } from '@/api/nodes'
import {
  DEFAULT_STATUS_PAGE_FIELDS,
  useSettings,
  useUpdateSettings,
  type StatusPageFields,
  type StatusPageNode,
} from '@/api/settings'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'

const RESERVED_PORTAL_PATHS = new Set([
  '/api',
  '/sub',
  '/dl',
  '/ws',
  '/assets',
  '/healthz',
  '/portal',
  '/login',
  '/status.json',
])

const FIELD_OPTIONS: Array<{
  key: keyof StatusPageFields
  label: string
  hint: string
}> = [
  { key: 'online', label: '在线状态', hint: '默认开' },
  { key: 'cpu', label: 'CPU', hint: '默认开' },
  { key: 'mem', label: '内存', hint: '默认开' },
  { key: 'disk', label: '磁盘', hint: '默认开' },
  { key: 'uptime', label: '运行时长', hint: '默认开' },
  { key: 'load', label: '系统负载', hint: '默认开' },
  { key: 'net_speed', label: '实时网速', hint: '默认关' },
  { key: 'traffic', label: '累计流量', hint: '默认关' },
  { key: 'region', label: '地区标签', hint: '默认关' },
]

function normalizePath(raw: string): string {
  const s = raw.trim()
  if (!s || s === '/') return ''
  return s.replace(/\/+$/, '')
}

function validatePortalPath(raw: string, adminPath: string, enabled: boolean): string {
  const v = normalizePath(raw)
  if (!v) {
    return enabled ? '启用首页伪装时必须设置自定义用户门户路径' : ''
  }
  if (!/^\/[A-Za-z0-9_-]{4,64}$/.test(v)) {
    return '门户路径须为 / 后接 4–64 位字母、数字、_ 或 -（例如 /my-portal）'
  }
  if (RESERVED_PORTAL_PATHS.has(v.toLowerCase())) {
    return `门户路径不能使用保留路径 ${v}`
  }
  const normAdmin = normalizePath(adminPath)
  if (normAdmin && v.toLowerCase() === normAdmin.toLowerCase()) {
    return '门户路径不能与后台路径相同'
  }
  return ''
}

export function StatusPageSection() {
  const settingsQ = useSettings()
  const nodesQ = useNodes()
  const updateMut = useUpdateSettings()

  const [enabled, setEnabled] = useState(false)
  const [portalPath, setPortalPath] = useState('')
  const [title, setTitle] = useState('服务器状态')
  const [subtitle, setSubtitle] = useState('')
  const [fields, setFields] = useState<StatusPageFields>(DEFAULT_STATUS_PAGE_FIELDS)
  const [selectedNodes, setSelectedNodes] = useState<StatusPageNode[]>([])
  const [formErr, setFormErr] = useState('')
  const [confirmEnableOpen, setConfirmEnableOpen] = useState(false)

  const serverSnapshot = useMemo(() => {
    const d = settingsQ.data
    if (!d) return null
    return {
      enabled: Boolean(d.status_page_enabled),
      portalPath: d.portal_path === '/' ? '' : (d.portal_path ?? ''),
      title:
        !d.status_page_title || d.status_page_title === 'Server Status'
          ? '服务器状态'
          : d.status_page_title,
      subtitle: d.status_page_subtitle ?? '',
      fields: { ...DEFAULT_STATUS_PAGE_FIELDS, ...(d.status_page_fields ?? {}) },
      selectedNodes: (d.status_page_nodes ?? []).map((n) => ({
        node_id: n.node_id,
        alias: n.alias,
        region_label: n.region_label ?? '',
      })),
    }
  }, [settingsQ.data])

  const isDirty = useMemo(() => {
    if (!serverSnapshot) return false
    return (
      enabled !== serverSnapshot.enabled ||
      portalPath !== serverSnapshot.portalPath ||
      title !== serverSnapshot.title ||
      subtitle !== serverSnapshot.subtitle ||
      JSON.stringify(fields) !== JSON.stringify(serverSnapshot.fields) ||
      JSON.stringify(selectedNodes) !== JSON.stringify(serverSnapshot.selectedNodes)
    )
  }, [serverSnapshot, enabled, portalPath, title, subtitle, fields, selectedNodes])

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  const syncFromServer = useCallback((snap: NonNullable<typeof serverSnapshot>) => {
    setEnabled(snap.enabled)
    setPortalPath(snap.portalPath)
    setTitle(snap.title)
    setSubtitle(snap.subtitle)
    setFields(snap.fields)
    setSelectedNodes(snap.selectedNodes)
    setFormErr('')
  }, [])

  useEffect(() => {
    if (!serverSnapshot) return
    if (!initializedRef.current || !dirtyRef.current) {
      initializedRef.current = true
      syncFromServer(serverSnapshot)
    }
  }, [serverSnapshot, syncFromServer])

  const allNodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data])
  const nodeMap = useMemo(() => {
    const m = new Map<number, (typeof allNodes)[number]>()
    for (const n of allNodes) m.set(n.id, n)
    return m
  }, [allNodes])

  const selectedIdSet = useMemo(
    () => new Set(selectedNodes.map((n) => n.node_id)),
    [selectedNodes],
  )
  const unselectedNodes = useMemo(
    () => allNodes.filter((n) => !selectedIdSet.has(n.id)),
    [allNodes, selectedIdSet],
  )

  const currentAdminPath = normalizePath(settingsQ.data?.admin_path || '/')
  const hasCustomAdminPath = Boolean(currentAdminPath)
  const normPortalPath = normalizePath(portalPath)
  const savedPortalPath = normalizePath(settingsQ.data?.portal_path || '')
  const basePath = getBasePath()
  const origin = typeof window !== 'undefined' ? window.location.origin : ''
  const previewStatusURL = `${origin}${basePath === '/' ? '/' : `${basePath}/`}`
  const previewAdminURL = currentAdminPath
    ? `${origin}${joinPaths(basePath, currentAdminPath)}`
    : `${origin}${basePath}`
  const savedPortalURL = savedPortalPath
    ? `${origin}${joinPaths(basePath, savedPortalPath)}`
    : ''
  const draftPortalURL = normPortalPath
    ? `${origin}${joinPaths(basePath, normPortalPath)}`
    : ''

  const addNode = (nodeId: number) => {
    const node = nodeMap.get(nodeId)
    if (!node) return
    setSelectedNodes((prev) => [
      ...prev,
      {
        node_id: node.id,
        alias: node.name,
        region_label: node.effective_country_code || '',
      },
    ])
  }

  const removeNode = (nodeId: number) => {
    setSelectedNodes((prev) => prev.filter((n) => n.node_id !== nodeId))
  }

  const moveNode = (from: number, to: number) => {
    if (to < 0 || to >= selectedNodes.length || from === to) return
    setSelectedNodes((prev) => {
      const next = [...prev]
      const [moved] = next.splice(from, 1)
      next.splice(to, 0, moved)
      return next
    })
  }

  const updateNodeItem = (idx: number, patch: Partial<StatusPageNode>) => {
    setSelectedNodes((prev) =>
      prev.map((item, i) => (i === idx ? { ...item, ...patch } : item)),
    )
  }

  const validateBeforeSave = (): string => {
    if (enabled && !hasCustomAdminPath) {
      return '启用首页伪装前，请先在上方「基础与网络地址」中设置自定义后台路径（admin_path）'
    }
    const portalErr = validatePortalPath(portalPath, settingsQ.data?.admin_path || '/', enabled)
    if (portalErr) return portalErr
    if (Array.from(title.trim()).length > 64) {
      return '状态页标题最长 64 个字符'
    }
    if (Array.from(subtitle.trim()).length > 128) {
      return '状态页副标题最长 128 个字符'
    }
    if (selectedNodes.length > 200) {
      return '最多配置 200 台展示服务器'
    }
    for (const item of selectedNodes) {
      const a = item.alias.trim()
      if (!a) return '已勾选服务器的对外别名不能为空'
      if (Array.from(a).length > 64) return `别名「${a}」超过 64 个字符`
      if (Array.from((item.region_label ?? '').trim()).length > 32) {
        return `地区标签「${item.region_label}」超过 32 个字符`
      }
    }
    return ''
  }

  const doSave = async () => {
    setFormErr('')
    try {
      const cleanTitle = title.trim() || '服务器状态'
      const cleanSubtitle = subtitle.trim()
      const cleanNodes = selectedNodes.map((n) => ({
        node_id: n.node_id,
        alias: n.alias.trim(),
        region_label: (n.region_label ?? '').trim(),
      }))
      await updateMut.mutateAsync({
        portal_path: normPortalPath,
        status_page_enabled: enabled,
        status_page_title: cleanTitle,
        status_page_subtitle: cleanSubtitle,
        status_page_fields: fields,
        status_page_nodes: cleanNodes,
      })
      setPortalPath(normPortalPath)
      setTitle(cleanTitle)
      setSubtitle(cleanSubtitle)
      setSelectedNodes(cleanNodes)
      setConfirmEnableOpen(false)
      toast.success(enabled ? '首页伪装设置已保存并生效' : '首页伪装设置已保存')
    } catch (err) {
      setConfirmEnableOpen(false)
      const msg = err instanceof Error ? err.message : '保存首页伪装设置失败'
      setFormErr(msg)
      toast.error(msg)
    }
  }

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    const err = validateBeforeSave()
    if (err) {
      setFormErr(err)
      return
    }
    setFormErr('')
    const wasEnabled = Boolean(settingsQ.data?.status_page_enabled)
    if (!wasEnabled && enabled) {
      setConfirmEnableOpen(true)
      return
    }
    void doSave()
  }

  return (
    <>
      <Card id="settings-status-page">
        <CardHeader>
          <div>
            <CardTitle className="flex flex-wrap items-center gap-2">
              <span>首页伪装（服务器状态页）</span>
              {settingsQ.data?.status_page_enabled ? (
                <Badge variant="success">已启用</Badge>
              ) : (
                <Badge variant="default">未启用</Badge>
              )}
              {isDirty && <Badge variant="warning">有未保存修改</Badge>}
            </CardTitle>
            <CardDescription>
              启用后首页（/）展示公开服务器状态监控页，后台、用户门户与 API 均隐藏在自定义路径后，其余路径返回同风格 404
            </CardDescription>
          </div>
          {settingsQ.data?.status_page_enabled && (
            <a
              href={previewStatusURL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex h-7 items-center gap-1 rounded-[6px] border border-border-strong bg-card px-2.5 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
            >
              预览状态页
              <ExternalLink className="size-3" />
            </a>
          )}
        </CardHeader>

        <CardContent>
          {settingsQ.isLoading ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-12 w-full" />
              <Skeleton className="h-24 w-full" />
            </div>
          ) : settingsQ.isError ? (
            <ErrorState
              title="加载首页伪装设置失败"
              message={settingsQ.error instanceof Error ? settingsQ.error.message : '请稍后重试'}
              onRetry={() => void settingsQ.refetch()}
            />
          ) : (
            <form onSubmit={handleSubmit} className="flex flex-col gap-4" noValidate>
              {/* Enable Toggle */}
              <div className="flex items-center justify-between gap-4 rounded-[8px] border border-border bg-muted/40 px-3.5 py-3">
                <div className="min-w-0">
                  <div className="text-[13.5px] font-semibold text-foreground">
                    启用首页伪装（公开服务器状态页）
                  </div>
                  <div className="text-[12px] text-muted-foreground">
                    关闭时保持原有行为不变；开启前需先配置自定义后台路径（admin_path）与门户路径（portal_path）
                  </div>
                </div>
                <Switch
                  checked={enabled}
                  onChange={setEnabled}
                  aria-label="启用首页伪装"
                />
              </div>

              {/* Warnings */}
              {enabled && !hasCustomAdminPath && (
                <div className="flex items-start gap-2 rounded-[8px] border border-warning-border bg-warning-soft px-3 py-2.5 text-[12.5px] text-warning">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>
                    当前后台路径仍为根路径 <code className="tabular-mono">/</code>。请先在上方「基础与网络地址」中配置自定义后台路径（如 <code className="tabular-mono">/admin-panel</code>），再开启首页伪装。
                  </span>
                </div>
              )}

              {enabled && hasCustomAdminPath && (
                <div className="flex items-start gap-2 rounded-[8px] border border-info-border bg-info-soft px-3 py-2.5 text-[12px] text-info">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <div className="flex flex-col gap-1">
                    <span>保存后首页（/）将变为服务器状态页，请务必牢记后台和门户路径：</span>
                    <div className="tabular-mono flex flex-wrap gap-x-4 gap-y-1 text-[11.5px]">
                      <span>后台：{previewAdminURL}</span>
                      <span>门户：{draftPortalURL || '（请先填写下方门户路径）'}</span>
                    </div>
                  </div>
                </div>
              )}

              {/* Path + Title + Subtitle */}
              <div className="grid grid-cols-1 gap-3.5 md:grid-cols-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="sp-portal-path">
                    用户门户路径（portal_path）{enabled ? ' *' : ''}
                  </Label>
                  <Input
                    id="sp-portal-path"
                    className="tabular-mono"
                    value={portalPath}
                    onChange={(e) => setPortalPath(e.target.value)}
                    placeholder="/my-portal"
                  />
                  <span className="text-[11.5px] text-muted-foreground">
                    格式：/ 后接 4–64 位字母、数字、_ 或 -，不可与后台路径或保留路径冲突
                  </span>
                </div>

                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="sp-title">状态页标题</Label>
                  <Input
                    id="sp-title"
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="服务器状态"
                    maxLength={64}
                  />
                  <span className="text-[11.5px] text-muted-foreground">
                    留空默认「服务器状态」（最多 64 字符）
                  </span>
                </div>

                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="sp-subtitle">状态页副标题（可选）</Label>
                  <Input
                    id="sp-subtitle"
                    value={subtitle}
                    onChange={(e) => setSubtitle(e.target.value)}
                    placeholder="实时运行监测"
                    maxLength={128}
                  />
                  <span className="text-[11.5px] text-muted-foreground">
                    可留空不显示（最多 128 字符）
                  </span>
                </div>
              </div>

              {/* Fields Checkboxes */}
              <div className="flex flex-col gap-2">
                <Label>公开显示字段</Label>
                <div className="grid grid-cols-2 gap-2 rounded-[8px] border border-border bg-muted/25 p-3 sm:grid-cols-3 lg:grid-cols-5">
                  {FIELD_OPTIONS.map((opt) => (
                    <label
                      key={opt.key}
                      className="inline-flex cursor-pointer items-center gap-2 text-[12.5px] text-foreground"
                    >
                      <input
                        type="checkbox"
                        checked={Boolean(fields[opt.key])}
                        onChange={(e) =>
                          setFields((prev) => ({ ...prev, [opt.key]: e.target.checked }))
                        }
                        className="size-3.5 accent-primary"
                      />
                      <span>{opt.label}</span>
                      <span className="text-[10.5px] text-muted-foreground">({opt.hint})</span>
                    </label>
                  ))}
                </div>
              </div>

              {/* Nodes Selection, Alias & Ordering */}
              <div className="flex flex-col gap-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Label>展示服务器与对外别名（已选 {selectedNodes.length} 台，按顺序展示）</Label>
                  <span className="text-[11.5px] text-muted-foreground">
                    未勾选的服务器不会出现在公开接口中；请使用中性别名，勿暴露真实主机名或 IP
                  </span>
                </div>

                {selectedNodes.length === 0 ? (
                  <div className="rounded-[8px] border border-dashed border-border py-5 text-center text-[12.5px] text-muted-foreground">
                    暂未勾选任何服务器，请从下方可用服务器列表点击添加
                  </div>
                ) : (
                  <div className="flex flex-col gap-2">
                    {selectedNodes.map((item, idx) => {
                      const realNode = nodeMap.get(item.node_id)
                      return (
                        <div
                          key={item.node_id}
                          className="grid grid-cols-1 items-center gap-2 rounded-[8px] border border-border bg-muted/30 p-2.5 sm:grid-cols-[160px_1fr_140px_auto]"
                        >
                          <div className="min-w-0">
                            <div className="truncate text-[12.5px] font-semibold text-foreground">
                              {realNode ? realNode.name : `服务器 #${item.node_id}`}
                            </div>
                            <div className="tabular-mono text-[11px] text-muted-foreground">
                              ID #{item.node_id} · {realNode?.online ? '在线' : '离线'}
                            </div>
                          </div>

                          <Input
                            value={item.alias}
                            onChange={(e) => updateNodeItem(idx, { alias: e.target.value })}
                            placeholder="对外别名（如 HK-01）"
                            maxLength={64}
                            aria-label="对外别名"
                          />

                          <Input
                            value={item.region_label ?? ''}
                            onChange={(e) =>
                              updateNodeItem(idx, { region_label: e.target.value })
                            }
                            placeholder="地区标签（如 HK）"
                            maxLength={32}
                            aria-label="地区标签"
                          />

                          <div className="flex items-center justify-end gap-1">
                            <Button
                              type="button"
                              variant="outline"
                              size="icon-sm"
                              disabled={idx === 0}
                              aria-label="上移"
                              onClick={() => moveNode(idx, idx - 1)}
                            >
                              <ArrowUp className="size-3.5" />
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              size="icon-sm"
                              disabled={idx === selectedNodes.length - 1}
                              aria-label="下移"
                              onClick={() => moveNode(idx, idx + 1)}
                            >
                              <ArrowDown className="size-3.5" />
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              aria-label="移除服务器"
                              className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                              onClick={() => removeNode(item.node_id)}
                            >
                              <Trash2 className="size-3.5" />
                            </Button>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}

                {unselectedNodes.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    <span className="text-[11.5px] text-muted-foreground">添加服务器：</span>
                    {unselectedNodes.map((n) => (
                      <Button
                        key={n.id}
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() => addNode(n.id)}
                      >
                        <Plus className="size-3" />
                        {n.name}
                      </Button>
                    ))}
                  </div>
                )}
              </div>

              {formErr && (
                <div className="rounded-[8px] border border-destructive/35 bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive">
                  {formErr}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex flex-wrap items-center gap-3 text-[12px] text-muted-foreground">
                  {settingsQ.data?.status_page_enabled && (
                    <>
                      <a
                        href={previewStatusURL}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-primary-ink hover:underline"
                      >
                        状态页首页 <ExternalLink className="size-3" />
                      </a>
                      {savedPortalURL && (
                        <a
                          href={savedPortalURL}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-primary-ink hover:underline"
                        >
                          用户门户 ({savedPortalPath}) <ExternalLink className="size-3" />
                        </a>
                      )}
                    </>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {isDirty && serverSnapshot && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={updateMut.isPending}
                      onClick={() => syncFromServer(serverSnapshot)}
                    >
                      撤销
                    </Button>
                  )}
                  <Button
                    variant="default"
                    type="submit"
                    size="sm"
                    disabled={!isDirty || updateMut.isPending}
                  >
                    {updateMut.isPending ? '保存中…' : '保存'}
                  </Button>
                </div>
              </div>
            </form>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmEnableOpen}
        onOpenChange={setConfirmEnableOpen}
        title="确认启用首页伪装"
        description={`启用后首页 / 将变为公开服务器状态页，所有未匹配路径返回 404。请务必记住后台路径（${previewAdminURL}）和用户门户路径（${draftPortalURL}）。`}
        confirmLabel="我已记住路径，确认启用"
        loading={updateMut.isPending}
        onConfirm={() => void doSave()}
      />
    </>
  )
}
