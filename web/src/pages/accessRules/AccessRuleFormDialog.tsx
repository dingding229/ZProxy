import type {
  AccessRule,
  AccessRuleAction,
  AccessRuleMatchType,
  AccessRuleScopeType,
} from '@/api/types'
import {
  SNIFF_PROTOCOLS,
  isValidSniffProtocol,
  normalizeSniffProtocol,
} from '@/lib/sniffProtocols'
import { useModalDirty } from '@/lib/useDirtyForm'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'

export interface AccessRuleMatchTypeOption {
  value: AccessRuleMatchType
  label: string
  placeholder: string
}

export function AccessRuleFormDialog({
  open,
  onOpenChange,
  editingRule,
  saving,
  matchTypes,
  plans,
  users,
  name,
  onNameChange,
  priority,
  onPriorityChange,
  matchType,
  onMatchTypeChange,
  action,
  onActionChange,
  pattern,
  onPatternChange,
  scopeType,
  onScopeTypeChange,
  scopeID,
  onScopeIDChange,
  remark,
  onRemarkChange,
  onSave,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  editingRule: AccessRule | null
  saving: boolean
  matchTypes: readonly AccessRuleMatchTypeOption[]
  plans: Array<{ id: number; name: string }>
  users: Array<{ id: number; name: string }>
  name: string
  onNameChange: (v: string) => void
  priority: string
  onPriorityChange: (v: string) => void
  matchType: AccessRuleMatchType
  onMatchTypeChange: (v: AccessRuleMatchType) => void
  action: AccessRuleAction
  onActionChange: (v: AccessRuleAction) => void
  pattern: string
  onPatternChange: (v: string) => void
  scopeType: AccessRuleScopeType
  onScopeTypeChange: (v: AccessRuleScopeType) => void
  scopeID: number
  onScopeIDChange: (v: number) => void
  remark: string
  onRemarkChange: (v: string) => void
  onSave: () => void
}) {
  const currentMatchMeta = matchTypes.find((m) => m.value === matchType)
  const isProtocol = matchType === 'protocol'
  const normalizedProto = isProtocol ? normalizeSniffProtocol(pattern) : null
  const trimmedPattern = pattern.trim()
  const hasUnknownProtocol = isProtocol && Boolean(trimmedPattern) && !isValidSniffProtocol(trimmedPattern)
  const protocolSelectValue = normalizedProto ?? trimmedPattern
  const protocolOptions: SelectOption[] = hasUnknownProtocol
    ? [
        {
          value: trimmedPattern,
          label: `未知值：${trimmedPattern}`,
          description: '历史数据中的无效协议值，请重新选择受支持的协议',
          disabled: true,
        },
        ...SNIFF_PROTOCOLS.map((p) => ({
          value: p.value,
          label: p.label,
          description: p.description,
        })),
      ]
    : SNIFF_PROTOCOLS.map((p) => ({
        value: p.value,
        label: p.label,
        description: p.description,
      }))

  const { dirty: isDirty } = useModalDirty(
    open,
    { name, priority, matchType, action, pattern, scopeType, scopeID, remark },
    { resetKey: editingRule?.id ?? 'new' },
  )

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={isDirty}
      closeable={!saving}
      title={editingRule ? '编辑访问控制规则' : '新建访问控制规则'}
      description="规则按优先级数值升序匹配，命中第一条后生效。"
      footer={({ requestClose }) => (
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={requestClose} disabled={saving}>
            取消
          </Button>
          <Button variant="default" onClick={onSave} disabled={saving || hasUnknownProtocol}>
            保存
          </Button>
        </div>
      )}
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1.5">
            <Label htmlFor="ar-name">规则名称（可选）</Label>
            <Input
              id="ar-name"
              value={name}
              onChange={(e) => onNameChange(e.target.value)}
              placeholder="如：拦截 BT"
            />
          </div>
          <div className="space-y-1.5">
            <Label>优先级（越小越优先）</Label>
            <Input
              type="number"
              value={priority}
              onChange={(e) => onPriorityChange(e.target.value)}
            />
          </div>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1.5">
            <Label>匹配类型</Label>
            <Select
              value={matchType}
              onChange={(v) => onMatchTypeChange(v as AccessRuleMatchType)}
              options={matchTypes.map((m) => ({ value: m.value, label: m.label }))}
              className="w-full"
            />
          </div>
          <div className="space-y-1.5">
            <Label>动作</Label>
            <Select
              value={action}
              onChange={(v) => onActionChange(v as AccessRuleAction)}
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
          {isProtocol ? (
            <>
              <Select
                id="ar-match-val"
                value={protocolSelectValue}
                onChange={onPatternChange}
                options={protocolOptions}
                placeholder="请选择协议"
                ariaLabel="协议嗅探匹配模式"
                className="w-full"
              />
              {hasUnknownProtocol && (
                <p className="text-xs text-destructive">
                  当前历史值「{trimmedPattern}」不受支持，请重新选择上方有效协议后再保存。
                </p>
              )}
            </>
          ) : (
            <Input
              id="ar-match-val"
              value={pattern}
              onChange={(e) => onPatternChange(e.target.value)}
              placeholder={currentMatchMeta?.placeholder ?? ''}
            />
          )}
          {matchType === 'domain_regex' && (
            <p className="text-xs text-muted-foreground">
              使用 Go RE2 正则语法，匹配目标域名（不区分大小写，自动去除末尾点），最长 2048 字符。示例：
              <code className="ml-1 rounded bg-muted px-1 py-0.5 font-mono text-[11px]">
                (^|\.)(xunlei|thunder)(\.|$)
              </code>
            </p>
          )}
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1.5">
            <Label>作用域</Label>
            <Select
              value={scopeType}
              onChange={(v) => {
                const next = v as AccessRuleScopeType
                onScopeTypeChange(next)
                if (next !== scopeType) onScopeIDChange(0)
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
                onChange={(v) => onScopeIDChange(Number(v))}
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
                onChange={(v) => onScopeIDChange(Number(v))}
                options={users.map((u) => ({ value: String(u.id), label: u.name }))}
                placeholder="请选择用户"
                className="w-full"
              />
            </div>
          )}
        </div>
        <div className="space-y-1.5">
          <Label>备注（可选）</Label>
          <Input
            value={remark}
            onChange={(e) => onRemarkChange(e.target.value)}
            placeholder="补充说明"
          />
        </div>
      </div>
    </Dialog>
  )
}
