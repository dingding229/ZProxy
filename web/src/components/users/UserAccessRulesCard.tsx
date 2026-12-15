import { Link } from '@tanstack/react-router'
import { ShieldBan } from 'lucide-react'
import { useUserEffectiveAccessRules } from '@/api/accessRules'
import { formatSniffProtocolRuleValue } from '@/lib/sniffProtocols'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

const MATCH_TYPE_LABEL: Record<string, string> = {
  domain: '完整域名',
  domain_suffix: '域名后缀',
  domain_keyword: '域名关键词',
  domain_regex: '域名正则',
  ip_cidr: 'IP / CIDR',
  port: '端口',
  protocol: '协议',
}

const SCOPE_LABEL: Record<string, string> = {
  global: '全局',
  plan: '套餐',
  user: '用户专属',
}

export function UserAccessRulesCard({ userId }: { userId: number }) {
  const q = useUserEffectiveAccessRules(userId)
  const rules = q.data ?? []

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-3">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldBan className="size-4 text-muted-foreground" />
            生效的审计规则
          </CardTitle>
          <CardDescription className="mt-1">
            包含全局规则、该用户活跃套餐绑定的规则及用户专属规则（按优先级从高到低匹配；未开启访问日志的 Snell 入站规则不生效）。
          </CardDescription>
        </div>
        <Link
          to="/access-rules"
          className="inline-flex h-8 shrink-0 items-center rounded-[8px] border border-border bg-card px-2.5 text-[12px] font-medium text-foreground hover:bg-muted"
        >
          管理访问规则
        </Link>
      </CardHeader>
      <CardContent>
        {rules.length === 0 ? (
          <div className="py-5 text-center text-sm text-muted-foreground">
            当前没有对该用户生效的审计规则
          </div>
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>优先级</TableHead>
                  <TableHead>名称</TableHead>
                  <TableHead>类型</TableHead>
                  <TableHead>匹配模式</TableHead>
                  <TableHead>动作</TableHead>
                  <TableHead>来源</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell className="font-mono text-xs">{r.priority}</TableCell>
                    <TableCell className="text-xs font-medium">{r.name || '—'}</TableCell>
                    <TableCell className="text-xs whitespace-nowrap">
                      {MATCH_TYPE_LABEL[r.match_type] ?? r.match_type}
                    </TableCell>
                    <TableCell className="max-w-[260px] truncate font-mono text-xs" title={r.pattern}>
                      {r.match_type === 'protocol' ? formatSniffProtocolRuleValue(r.pattern) : r.pattern}
                    </TableCell>
                    <TableCell>
                      <Badge variant={r.action === 'block' ? 'destructive' : 'info'}>
                        {r.action === 'block' ? '拦截' : '仅记录'}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs whitespace-nowrap">
                      <Badge
                        variant={
                          r.scope_type === 'user'
                            ? 'teal'
                            : r.scope_type === 'plan'
                              ? 'info'
                              : 'default'
                        }
                      >
                        {SCOPE_LABEL[r.scope_type] ?? r.scope_type}
                        {r.scope_type === 'plan' ? ` #${r.scope_id}` : ''}
                      </Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
