import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  GripVertical,
  Pencil,
  Plus,
  SearchCheck,
  ShieldBan,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  useAccessRules,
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
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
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
  { value: 'ip_cidr', label: 'IP / CIDR (ip_cidr)', placeholder: '203.0.113.0/24' },
  { value: 'port', label: '端口 (port)', placeholder: '25,465,587 或 6881-6889' },
  { value: 'protocol', label: '协议嗅探 (protocol)', placeholder: 'bittorrent / tls / http / quic' },
]

const MATCH_LABEL: Record<string, string> = {
  domain: '完整域名',
  domain_suffix: '域名后缀',
  domain_keyword: '域名关键词',
  ip_cidr: 'IP / CIDR',
  port: '端口',
  protocol: '协议',
}

export function AccessRulesPage() {
  const rulesQ = useAccessRules()
  const plansQ = usePlans()
  const usersQ = useUsers()
  const inboundsQ = useAllInbounds()

  const createM = useCreateAccessRule()
  const updateM = useUpdateAccessRule()
  const deleteM = useDeleteAccessRule()
  const reorderM = useReorderAccessRules()
  const testM = useTestAccessRules()

  const rules = rulesQ.data ?? []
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
    setPriority(String((rules.length + 1) * 10))
    setRemark('')
    setDialogOpen(true)
  }

  const openEdit = (r: AccessRule) => {
    setEditingRule(r)
    setName(r.name)
    setMatchType(r.match_type)
    setPattern(r.pattern)
    setAction(r.action)
    setScopeType(r.scope_type)
    setScopeID(r.scope_id)
    setPriority(String(r.priority))
    setRemark(r.remark)
    setDialogOpen(true)
  }

  const handleSave = async () => {
    const p = pattern.trim()
    if (!p) {
      toast.error('请填写匹配模式')
      return
    }
    const prio = Number(priority) || 100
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

  const handleDelete = async (r: AccessRule) => {
    try {
      await deleteM.mutateAsync(r.id)
      toast.success('访问规则已删除')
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

  const handleTest = async () => {
    const raw = testHost.trim()
    if (!raw) {
      toast.error('请输入待测试的域名或 IP')
      return
    }
    const isIP =
      /^[\da-fA-F:.]+$/.test(raw) && (raw.includes('.') || raw.includes(':')) && !/[g-zG-Z]/.test(raw)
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

  const currentMatchMeta = MATCH_TYPES.find((m) => m.value === matchType)

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold tracking-tight">
            <ShieldBan className="size-6 text-primary" />
            访问控制规则
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            按优先级匹配并拦截（block）或仅记录（log）指定域名、IP/CIDR、端口及协议，优先于用户分流规则执行。
          </p>
        </div>
        <Button onClick={openCreate}>
          <Plus className="mr-1.5 size-4" />
          新建规则
        </Button>
      </div>

      {nonAuditedSnellCount > 0 && (
        <div className="flex items-start gap-2.5 rounded-lg border border-warning-border bg-warning-soft p-3 text-sm text-warning">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            当前有 {nonAuditedSnellCount} 个 Snell 入站未开启「访问日志」（审计模式），访问控制规则对未开启审计的
            Snell 入站不生效。如需启用，请在对应入站详情中打开访问日志。
          </span>
        </div>
      )}

      {/* 测试匹配 */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <SearchCheck className="size-4 text-muted-foreground" />
            测试匹配
          </CardTitle>
          <CardDescription>输入目标域名 / IP、端口与可选用户，预览最先命中的规则。</CardDescription>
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
            <Button onClick={() => void handleTest()} disabled={testM.isPending}>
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

      {/* 规则列表（支持拖拽排序） */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">规则列表（拖拽行可调整优先级）</CardTitle>
        </CardHeader>
        <CardContent>
          {rules.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">
              暂无访问控制规则，点击右上角「新建规则」开始配置
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-8" />
                    <TableHead>优先级</TableHead>
                    <TableHead>名称 / 备注</TableHead>
                    <TableHead>匹配类型</TableHead>
                    <TableHead>匹配模式</TableHead>
                    <TableHead>动作</TableHead>
                    <TableHead>作用域</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rules.map((r) => {
                    const scopeDesc =
                      r.scope_type === 'global'
                        ? '全局'
                        : r.scope_type === 'plan'
                          ? `套餐：${planNameByID.get(r.scope_id) ?? `#${r.scope_id}`}`
                          : `用户：${userNameByID.get(r.scope_id) ?? `#${r.scope_id}`}`
                    return (
                      <TableRow
                        key={r.id}
                        draggable
                        onDragStart={() => setDragId(r.id)}
                        onDragOver={(e) => e.preventDefault()}
                        onDrop={() => void handleDropOn(r.id)}
                        className="cursor-move"
                      >
                        <TableCell className="text-muted-foreground">
                          <GripVertical className="size-4" />
                        </TableCell>
                        <TableCell className="font-mono text-xs">{r.priority}</TableCell>
                        <TableCell>
                          <div className="text-sm font-medium">{r.name || '-'}</div>
                          {r.remark && <div className="text-xs text-muted-foreground">{r.remark}</div>}
                        </TableCell>
                        <TableCell className="text-xs">{MATCH_LABEL[r.match_type] ?? r.match_type}</TableCell>
                        <TableCell className="font-mono text-xs">{r.pattern}</TableCell>
                        <TableCell>
                          <Badge variant={r.action === 'block' ? 'destructive' : 'info'}>
                            {r.action === 'block' ? '拦截' : '仅记录'}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">{scopeDesc}</TableCell>
                        <TableCell>
                          <Button
                            size="sm"
                            variant={r.enabled ? 'outline' : 'ghost'}
                            onClick={() => void handleToggle(r)}
                          >
                            {r.enabled ? '已启用' : '已停用'}
                          </Button>
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1">
                            <Button size="icon" variant="ghost" onClick={() => openEdit(r)} title="编辑">
                              <Pencil className="size-4" />
                            </Button>
                            <Button
                              size="icon"
                              variant="ghost"
                              className="text-destructive"
                              onClick={() => void handleDelete(r)}
                              title="删除"
                            >
                              <Trash2 className="size-4" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 新建 / 编辑弹窗 */}
      <Dialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        title={editingRule ? '编辑访问控制规则' : '新建访问控制规则'}
        description="规则按优先级数值升序匹配，命中第一条后生效。"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setDialogOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void handleSave()} disabled={createM.isPending || updateM.isPending}>
              保存
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="ar-name">规则名称（可选）</Label>
              <Input id="ar-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="如：拦截 BT" />
            </div>
            <div className="space-y-1.5">
              <Label>优先级（越小越优先）</Label>
              <Input type="number" value={priority} onChange={(e) => setPriority(e.target.value)} />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label>匹配类型</Label>
              <Select
                value={matchType}
                onChange={(v) => setMatchType(v as AccessRuleMatchType)}
                options={MATCH_TYPES.map((m) => ({ value: m.value, label: m.label }))}
                className="w-full"
              />
            </div>
            <div className="space-y-1.5">
              <Label>动作</Label>
              <Select
                value={action}
                onChange={(v) => setAction(v as AccessRuleAction)}
                options={[
                  { value: 'block', label: '拦截（block）' },
                  { value: 'log', label: '仅记录（log）' },
                ]}
                className="w-full"
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ar-match-val">匹配模式</Label>
            <Input
              id="ar-match-val"
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              placeholder={currentMatchMeta?.placeholder ?? ''}
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label>作用域</Label>
              <Select
                value={scopeType}
                onChange={(v) => {
                  const next = v as AccessRuleScopeType
                  setScopeType(next)
                  if (next === 'global') setScopeID(0)
                }}
                options={[
                  { value: 'global', label: '全局' },
                  { value: 'plan', label: '指定套餐' },
                  { value: 'user', label: '指定用户' },
                ]}
                className="w-full"
              />
            </div>
            {scopeType === 'plan' && (
              <div className="space-y-1.5">
                <Label>选择套餐</Label>
                <Select
                  value={String(scopeID)}
                  onChange={(v) => setScopeID(Number(v))}
                  options={plans.map((p) => ({ value: String(p.id), label: p.name }))}
                  placeholder="请选择套餐"
                  className="w-full"
                />
              </div>
            )}
            {scopeType === 'user' && (
              <div className="space-y-1.5">
                <Label>选择用户</Label>
                <Select
                  value={String(scopeID)}
                  onChange={(v) => setScopeID(Number(v))}
                  options={users.map((u) => ({ value: String(u.id), label: u.name }))}
                  placeholder="请选择用户"
                  className="w-full"
                />
              </div>
            )}
          </div>
          <div className="space-y-1.5">
            <Label>备注（可选）</Label>
            <Input value={remark} onChange={(e) => setRemark(e.target.value)} placeholder="补充说明" />
          </div>
        </div>
      </Dialog>
    </div>
  )
}
