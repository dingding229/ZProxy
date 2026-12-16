import { Suspense, lazy, useMemo, useState } from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  GripVertical,
  Pencil,
  Plus,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useAccessRulesWithMeta,
  useCreateAccessRule,
  useDeleteAccessRule,
  useReorderAccessRules,
  useTestAccessRules,
  useUpdateAccessRule,
} from '@/api/accessRules'
import { useAllInbounds } from '@/api/inbounds'
import { usePlans } from '@/api/plans'
import { useUsers } from '@/api/users'
import type {
  AccessRule,
  AccessRuleAction,
  AccessRuleMatchType,
  AccessRuleScopeType,
} from '@/api/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { isIPLiteral } from '@/lib/net'
import {
  formatSniffProtocolRuleValue,
  normalizeSniffProtocol,
  resolvePatternOnMatchTypeChange,
} from '@/lib/sniffProtocols'
import { Switch } from '@/components/ui/switch'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl, Tabs } from '@/components/ui/tabs'
import type { IPBlockSubTab } from '@/components/ipblocks/IPBlocksTab'

const IPBlocksTab = lazy(() =>
  import('@/components/ipblocks/IPBlocksTab').then((m) => ({ default: m.IPBlocksTab })),
)
const AccessRuleFormDialog = lazy(() =>
  import('./accessRules/AccessRuleFormDialog').then((m) => ({
    default: m.AccessRuleFormDialog,
  })),
)
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

const MATCH_TYPES: { value: AccessRuleMatchType; label: string; placeholder: string }[] = [
  { value: 'domain', label: '完整域名 (domain)', placeholder: 'ads.example.com' },
  { value: 'domain_suffix', label: '域名后缀 (domain_suffix)', placeholder: 'example.com' },
  { value: 'domain_keyword', label: '域名关键词 (domain_keyword)', placeholder: 'torrent' },
  { value: 'domain_regex', label: '域名正则 (domain_regex)', placeholder: '(^|\\.)(xunlei|thunder)(\\.|$)' },
  { value: 'ip_cidr', label: 'IP / CIDR (ip_cidr)', placeholder: '203.0.113.0/24' },
  { value: 'port', label: '端口 (port)', placeholder: '25,465,587 或 6881-6889' },
  { value: 'protocol', label: '协议嗅探 (protocol)', placeholder: 'bittorrent / tls / http / quic' },
]

const MATCH_LABEL: Record<string, string> = {
  domain: '完整域名',
  domain_suffix: '域名后缀',
  domain_keyword: '域名关键词',
  domain_regex: '域名正则',
  ip_cidr: 'IP / CIDR',
  port: '端口',
  protocol: '协议',
}

export function AccessRulesPage() {
  const navigate = useNavigate()
  const search = useSearch({ from: '/app/access-rules' })
  const activeTab: 'rules' | 'ip-blocks' = search.tab === 'ip-blocks' ? 'ip-blocks' : 'rules'
  const activeSubTab: IPBlockSubTab = search.sub ?? 'node-blocks'

  const setActiveTab = (next: 'rules' | 'ip-blocks') => {
    void navigate({
      to: '/access-rules',
      search: next === 'ip-blocks' ? { tab: 'ip-blocks', sub: activeSubTab } : {},
      replace: true,
    })
  }

  const setActiveSubTab = (next: IPBlockSubTab) => {
    void navigate({
      to: '/access-rules',
      search: { tab: 'ip-blocks', sub: next },
      replace: true,
    })
  }

  const rulesQ = useAccessRulesWithMeta()
  const plansQ = usePlans()
  const usersQ = useUsers()
  const inboundsQ = useAllInbounds()

  const createM = useCreateAccessRule()
  const updateM = useUpdateAccessRule()
  const deleteM = useDeleteAccessRule()
  const reorderM = useReorderAccessRules()
  const testM = useTestAccessRules()

  const rules = useMemo(() => rulesQ.data?.rules ?? [], [rulesQ.data?.rules])
  const unsupportedRegexNodes = useMemo(
    () => rulesQ.data?.unsupportedRegexNodes ?? [],
    [rulesQ.data?.unsupportedRegexNodes],
  )
  const hasEnabledRegexRule = useMemo(
    () => rules.some((r) => r.enabled && r.match_type === 'domain_regex'),
    [rules],
  )
  const [scopeFilter, setScopeFilter] = useState<'all' | AccessRuleScopeType>('all')
  const filteredRules = useMemo(
    () => (scopeFilter === 'all' ? rules : rules.filter((r) => r.scope_type === scopeFilter)),
    [rules, scopeFilter],
  )
  const plans = useMemo(() => plansQ.data ?? [], [plansQ.data])
  const users = useMemo(() => usersQ.data?.users ?? [], [usersQ.data?.users])

  const nonAuditedSnellCount = useMemo(
    () => (inboundsQ.data?.inbounds ?? []).filter((i) => i.protocol === 'snell' && !i.access_log).length,
    [inboundsQ.data?.inbounds],
  )

  const planNameByID = useMemo(() => new Map(plans.map((p) => [p.id, p.name])), [plans])
  const userNameByID = useMemo(() => new Map(users.map((u) => [u.id, u.name])), [users])

  // Dialog state
  const [dialogOpen, setDialogOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<AccessRule | null>(null)
  const [deletingRule, setDeletingRule] = useState<AccessRule | null>(null)
  const [name, setName] = useState('')
  const [matchType, setMatchType] = useState<AccessRuleMatchType>('domain_suffix')
  const [pattern, setPattern] = useState('')
  const [action, setAction] = useState<AccessRuleAction>('block')
  const [scopeType, setScopeType] = useState<AccessRuleScopeType>('global')
  const [scopeID, setScopeID] = useState<number>(0)
  const [priority, setPriority] = useState('100')
  const [remark, setRemark] = useState('')

  // Drag reorder state
  const [dragId, setDragId] = useState<number | null>(null)

  // Test match panel state
  const [testHost, setTestHost] = useState('')
  const [testPort, setTestPort] = useState('443')
  const [testUserID, setTestUserID] = useState('0')

  const openCreate = () => {
    setEditingRule(null)
    setName('')
    setMatchType('domain_suffix')
    setPattern('')
    setAction('block')
    setScopeType('global')
    setScopeID(0)
    const userRuleCount = rules.filter((r) => r.priority < 1000).length
    setPriority(String(Math.min((userRuleCount + 1) * 10, 900)))
    setRemark('')
    setDialogOpen(true)
  }

  const handleMatchTypeChange = (nextType: AccessRuleMatchType) => {
    setPattern((prev) => resolvePatternOnMatchTypeChange(matchType, nextType, prev))
    setMatchType(nextType)
  }

  const openEdit = (r: AccessRule) => {
    setEditingRule(r)
    setName(r.name)
    setMatchType(r.match_type)
    if (r.match_type === 'protocol') {
      setPattern(normalizeSniffProtocol(r.pattern) ?? r.pattern.trim())
    } else {
      setPattern(r.pattern)
    }
    setAction(r.action)
    setScopeType(r.scope_type)
    setScopeID(r.scope_id)
    setPriority(String(r.priority))
    setRemark(r.remark)
    setDialogOpen(true)
  }

  const handleSave = async () => {
    let p = pattern.trim()
    if (!p) {
      toast.error('请填写匹配模式')
      return
    }
    if (matchType === 'protocol') {
      const normalized = normalizeSniffProtocol(p)
      if (!normalized) {
        toast.error('请重新选择受支持的嗅探协议（BitTorrent / TLS / HTTP / QUIC）')
        return
      }
      p = normalized
    }
    if (matchType === 'domain_regex') {
      if (p.length > 2048) {
        toast.error('正则表达式长度不能超过 2048 个字符')
        return
      }
      try {
        new RegExp(p)
      } catch {
        toast.error('正则表达式语法有误，请检查括号与转义（以后端 Go RE2 校验为准）')
        return
      }
    }
    const parsedPrio = priority.trim() === '' ? 100 : Number(priority)
    const prio = Number.isNaN(parsedPrio) ? 100 : parsedPrio
    const sid = scopeType === 'global' ? 0 : scopeID
    if (scopeType !== 'global' && sid <= 0) {
      toast.error('请选择规则生效的套餐或用户')
      return
    }
    try {
      if (editingRule) {
        await updateM.mutateAsync({
          id: editingRule.id,
          body: {
            name: name.trim(),
            match_type: matchType,
            pattern: p,
            action,
            scope_type: scopeType,
            scope_id: sid,
            priority: prio,
            remark: remark.trim(),
          },
        })
        toast.success('访问规则已更新')
      } else {
        await createM.mutateAsync({
          name: name.trim(),
          match_type: matchType,
          pattern: p,
          action,
          scope_type: scopeType,
          scope_id: sid,
          priority: prio,
          enabled: true,
          remark: remark.trim(),
        })
        toast.success('访问规则已创建')
      }
      setDialogOpen(false)
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    }
  }

  const handleToggle = async (r: AccessRule) => {
    try {
      await updateM.mutateAsync({ id: r.id, body: { enabled: !r.enabled } })
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    }
  }

  const handleDeleteConfirm = async () => {
    if (!deletingRule) return
    try {
      await deleteM.mutateAsync(deletingRule.id)
      toast.success('访问规则已删除')
      setDeletingRule(null)
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    }
  }

  const handleDropOn = async (targetId: number) => {
    if (dragId === null || dragId === targetId) return
    const next = [...rules]
    const fromIdx = next.findIndex((x) => x.id === dragId)
    const toIdx = next.findIndex((x) => x.id === targetId)
    if (fromIdx < 0 || toIdx < 0) return
    const [moved] = next.splice(fromIdx, 1)
    next.splice(toIdx, 0, moved)
    setDragId(null)
    try {
      await reorderM.mutateAsync(next.map((x) => x.id))
      toast.success('优先级排序已保存')
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    }
  }

  const handleMoveRule = async (idx: number, delta: -1 | 1) => {
    const targetIdx = idx + delta
    if (targetIdx < 0 || targetIdx >= rules.length) return
    const next = [...rules]
    const [moved] = next.splice(idx, 1)
    next.splice(targetIdx, 0, moved)
    try {
      await reorderM.mutateAsync(next.map((x) => x.id))
      toast.success('优先级排序已保存')
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    }
  }

  const handleTest = async () => {
    const raw = testHost.trim()
    if (!raw) {
      toast.error('请输入待测试的域名或 IP')
      return
    }
    const isIP = isIPLiteral(raw)
    try {
      await testM.mutateAsync({
        user_id: Number(testUserID) || 0,
        host: isIP ? '' : raw,
        ip: isIP ? raw : '',
        port: Number(testPort) || 0,
      })
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    }
  }


  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">
            访问控制规则
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {activeTab === 'ip-blocks'
              ? '按来源 IP / CIDR 在服务器入口处拦截恶意连接，支持手动封禁、试运行观察与自动屏蔽。'
              : '按优先级匹配并拦截（block）或仅记录（log）指定域名、IP/CIDR、端口及协议，优先于用户分流规则执行。'}
          </p>
        </div>
        {activeTab === 'rules' && (
          <Button variant="default" onClick={openCreate}>
            <Plus className="mr-1.5 size-4" />
            新建规则
          </Button>
        )}
      </div>

      <Tabs
        value={activeTab}
        onChange={setActiveTab}
        items={[
          { value: 'rules', label: '访问规则' },
          { value: 'ip-blocks', label: 'IP 屏蔽' },
        ]}
      />

      {activeTab === 'ip-blocks' ? (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <IPBlocksTab subTab={activeSubTab} onSubTabChange={setActiveSubTab} />
        </Suspense>
      ) : (
        <>
          {nonAuditedSnellCount > 0 && (
            <div className="flex items-start gap-2.5 rounded-[8px] border border-warning-border bg-warning-soft p-3 text-sm text-warning">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>
                当前有 {nonAuditedSnellCount} 个 Snell 入站未开启「访问日志」（审计模式），访问控制规则对未开启审计的
                Snell 入站不生效。如需启用，请在对应入站详情中打开访问日志。
              </span>
            </div>
          )}

          {hasEnabledRegexRule && unsupportedRegexNodes.length > 0 && (
            <div className="flex items-start gap-2.5 rounded-[8px] border border-warning-border bg-warning-soft p-3 text-sm text-warning">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>
                部分服务器 Agent 版本过低，正则规则未生效（
                {unsupportedRegexNodes.map((n) => n.name || `#${n.id}`).join('、')}
                ）。请将对应服务器 Agent 升级至 1.0.2 及以上。
              </span>
            </div>
          )}

      {/* 测试匹配 */}
      <Card>
        <CardHeader className="pb-3">
          <div>
            <CardTitle>测试匹配</CardTitle>
            <CardDescription>输入目标域名 / IP、端口与可选用户，预览最先命中的规则。</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-5">
            <Input
              id="ar-test-target"
              placeholder="域名或 IP，例如 ads.example.com"
              value={testHost}
              onChange={(e) => setTestHost(e.target.value)}
              className="sm:col-span-2"
            />
            <Input
              type="number"
              placeholder="端口 (443)"
              value={testPort}
              onChange={(e) => setTestPort(e.target.value)}
            />
            <Select
              value={testUserID}
              onChange={setTestUserID}
              options={[
                { value: '0', label: '所有启用规则' },
                ...users.map((u) => ({ value: String(u.id), label: `用户：${u.name}` })),
              ]}
              className="w-full"
            />
            <Button variant="outline" onClick={() => void handleTest()} disabled={testM.isPending}>
              测试匹配
            </Button>
          </div>
          {testM.data && (
            <div className="rounded-md border bg-muted/40 px-3 py-2 text-sm">
              {testM.data.matched && testM.data.rule ? (
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={testM.data.rule.action === 'block' ? 'destructive' : 'info'}>
                    命中：{testM.data.rule.action === 'block' ? '拦截 (block)' : '仅记录 (log)'}
                  </Badge>
                  <span className="font-medium">
                    #{testM.data.rule.id} {testM.data.rule.name || testM.data.rule.pattern}
                  </span>
                  <span className="font-mono text-xs text-muted-foreground">
                    [{MATCH_LABEL[testM.data.rule.match_type]}] {testM.data.rule.pattern}
                  </span>
                </div>
              ) : (
                <span className="text-muted-foreground">未命中任何启用规则（允许通过）</span>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 规则列表（支持拖拽排序与作用域筛选） */}
      <Card>
        <CardHeader className="flex flex-wrap items-center justify-between gap-3 pb-3">
          <CardTitle>规则列表（{scopeFilter === 'all' ? '拖拽行可调整优先级' : `已筛选 ${filteredRules.length} 条`}）</CardTitle>
          <SegmentedControl
            value={scopeFilter}
            onChange={setScopeFilter}
            items={[
              { value: 'all', label: `全部 (${rules.length})` },
              { value: 'global', label: `全局 (${rules.filter((r) => r.scope_type === 'global').length})` },
              { value: 'plan', label: `套餐 (${rules.filter((r) => r.scope_type === 'plan').length})` },
              { value: 'user', label: `用户 (${rules.filter((r) => r.scope_type === 'user').length})` },
            ]}
          />
        </CardHeader>
        <CardContent className="p-0">
          {rulesQ.isLoading ? (
            <div className="flex flex-col gap-2 p-4">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : rulesQ.isError ? (
            <div className="p-4">
              <ErrorState
                title="加载访问控制规则失败"
                message={rulesQ.error instanceof Error ? rulesQ.error.message : '请稍后重试'}
                onRetry={() => void rulesQ.refetch()}
              />
            </div>
          ) : rules.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">
              暂无访问控制规则，点击右上角「新建规则」开始配置
            </div>
          ) : filteredRules.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">
              当前作用域下暂无访问控制规则
            </div>
          ) : (
            <>
              <div className="hidden overflow-x-auto md:block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-8" />
                      <TableHead className="w-16">优先级</TableHead>
                      <TableHead>名称 / 备注</TableHead>
                      <TableHead>匹配类型</TableHead>
                      <TableHead>匹配模式</TableHead>
                      <TableHead>动作</TableHead>
                      <TableHead>作用域</TableHead>
                      <TableHead className="w-20">启用</TableHead>
                      <TableHead className="w-24 text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredRules.map((r) => {
                      const scopeDesc =
                        r.scope_type === 'global'
                          ? '全局'
                          : r.scope_type === 'plan'
                            ? `套餐：${planNameByID.get(r.scope_id) ?? `#${r.scope_id}`}`
                            : `用户：${userNameByID.get(r.scope_id) ?? `#${r.scope_id}`}`
                      return (
                        <TableRow
                          key={r.id}
                          draggable={scopeFilter === 'all'}
                          onDragStart={() => scopeFilter === 'all' && setDragId(r.id)}
                          onDragOver={(e) => scopeFilter === 'all' && e.preventDefault()}
                          onDrop={() => scopeFilter === 'all' && void handleDropOn(r.id)}
                          className={scopeFilter === 'all' ? 'cursor-move' : undefined}
                        >
                          <TableCell className="text-muted-foreground">
                            <GripVertical className="size-4" />
                          </TableCell>
                          <TableCell className="font-mono text-xs">{r.priority}</TableCell>
                          <TableCell>
                            <div className="text-sm font-medium">{r.name || '—'}</div>
                            {r.remark && <div className="text-xs text-muted-foreground">{r.remark}</div>}
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-xs">{MATCH_LABEL[r.match_type] ?? r.match_type}</TableCell>
                          <TableCell className="max-w-[320px] truncate font-mono text-xs" title={r.pattern}>
                            {r.match_type === 'protocol' ? formatSniffProtocolRuleValue(r.pattern) : r.pattern}
                          </TableCell>
                          <TableCell>
                            <Badge variant={r.action === 'block' ? 'destructive' : 'info'}>
                              {r.action === 'block' ? '拦截' : '仅记录'}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">{scopeDesc}</TableCell>
                          <TableCell>
                            <Switch
                              checked={r.enabled}
                              disabled={updateM.isPending}
                              onChange={() => void handleToggle(r)}
                              ariaLabel={`切换规则 ${r.name || r.pattern} 启用状态`}
                            />
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex justify-end gap-1">
                              <Button size="icon-sm" variant="ghost" onClick={() => openEdit(r)} title="编辑" aria-label="编辑">
                                <Pencil className="size-3.5" />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                disabled={deleteM.isPending}
                                className="text-destructive hover:bg-destructive-soft hover:text-destructive"
                                onClick={() => setDeletingRule(r)}
                                title="删除"
                                aria-label="删除"
                              >
                                <Trash2 className="size-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>

              <div className="flex flex-col gap-2.5 p-3 md:hidden">
                {filteredRules.map((r, idx) => {
                  const scopeDesc =
                    r.scope_type === 'global'
                      ? '全局'
                      : r.scope_type === 'plan'
                        ? `套餐：${planNameByID.get(r.scope_id) ?? `#${r.scope_id}`}`
                        : `用户：${userNameByID.get(r.scope_id) ?? `#${r.scope_id}`}`
                  return (
                    <div
                      key={r.id}
                      className="flex flex-col gap-2 rounded-[10px] border border-border bg-muted/25 p-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate text-[13px] font-semibold text-foreground">
                            {r.name || r.pattern}
                          </div>
                          <div
                            className="tabular-mono mt-0.5 break-all text-[12px] text-muted-foreground"
                            title={r.pattern}
                          >
                            {r.match_type === 'protocol' ? formatSniffProtocolRuleValue(r.pattern) : r.pattern}
                          </div>
                        </div>
                        <Switch
                          checked={r.enabled}
                          disabled={updateM.isPending}
                          onChange={() => void handleToggle(r)}
                          ariaLabel={`切换规则 ${r.name || r.pattern} 启用状态`}
                        />
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                        <Badge variant={r.action === 'block' ? 'destructive' : 'info'}>
                          {r.action === 'block' ? '拦截' : '仅记录'}
                        </Badge>
                        <Badge variant="default">{MATCH_LABEL[r.match_type] ?? r.match_type}</Badge>
                        <span>优先级 {r.priority}</span>
                        <span>· {scopeDesc}</span>
                      </div>
                      {r.remark && (
                        <div className="break-words text-[12px] text-foreground-secondary">{r.remark}</div>
                      )}
                      <div className="flex flex-wrap items-center justify-between gap-1.5 border-t border-border pt-2">
                        <div className="flex items-center gap-1">
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={idx === 0 || reorderM.isPending}
                            onClick={() => void handleMoveRule(idx, -1)}
                            title="上移优先级"
                            aria-label={`上移规则 ${r.name || r.pattern}`}
                          >
                            <ArrowUp className="size-3" />
                            上移
                          </Button>
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={idx === rules.length - 1 || reorderM.isPending}
                            onClick={() => void handleMoveRule(idx, 1)}
                            title="下移优先级"
                            aria-label={`下移规则 ${r.name || r.pattern}`}
                          >
                            <ArrowDown className="size-3" />
                            下移
                          </Button>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <Button size="xs" variant="outline" onClick={() => openEdit(r)}>
                            编辑
                          </Button>
                          <Button
                            size="xs"
                            variant="destructive-outline"
                            disabled={deleteM.isPending}
                            onClick={() => setDeletingRule(r)}
                          >
                            删除
                          </Button>
                        </div>
                      </div>
                    </div>
                  )
                })}
              </div>
            </>
          )}
        </CardContent>
      </Card>

      {dialogOpen && (
        <Suspense fallback={null}>
          <AccessRuleFormDialog
            open={dialogOpen}
            onOpenChange={setDialogOpen}
            editingRule={editingRule}
            saving={createM.isPending || updateM.isPending}
            matchTypes={MATCH_TYPES}
            plans={plans}
            users={users}
            name={name}
            onNameChange={setName}
            priority={priority}
            onPriorityChange={setPriority}
            matchType={matchType}
            onMatchTypeChange={handleMatchTypeChange}
            action={action}
            onActionChange={setAction}
            pattern={pattern}
            onPatternChange={setPattern}
            scopeType={scopeType}
            onScopeTypeChange={setScopeType}
            scopeID={scopeID}
            onScopeIDChange={setScopeID}
            remark={remark}
            onRemarkChange={setRemark}
            onSave={() => void handleSave()}
          />
        </Suspense>
      )}

      <ConfirmDialog
        open={deletingRule !== null}
        onOpenChange={(open) => {
          if (!open) setDeletingRule(null)
        }}
        title="删除访问规则"
        description={
          deletingRule
            ? `确定删除规则「${deletingRule.name || deletingRule.pattern}」吗？删除后将立即同步下发到服务器。`
            : ''
        }
        confirmLabel="删除规则"
        loading={deleteM.isPending}
        onConfirm={() => void handleDeleteConfirm()}
      />
        </>
      )}
    </div>
  )
}
