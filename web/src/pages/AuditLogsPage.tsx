import { useState } from 'react'
import { FileText, RefreshCw } from 'lucide-react'
import { useAuditLogs, type AuditLogItem } from '@/api/audit'
import { fmtTime } from '@/lib/format'
import { formatShortUA } from '@/lib/ua'
import { useUrlIntParam, useUrlParam } from '@/lib/useUrlParams'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow, TruncateCell } from '@/components/ui/table'
import { Tabs } from '@/components/ui/tabs'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { IpWithGeo } from '@/components/IpWithGeo'
import { EventsTab } from '@/components/logs/EventsTab'

const ACTION_LABELS: Record<string, string> = {
  // 认证与会话
  'auth.login': '管理员登录',
  'auth.login_failed': '登录失败',
  'auth.logout': '管理员退出',
  'auth.password_change': '修改密码',
  'auth.session_revoke': '注销会话',
  'auth.sessions_revoke_others': '注销其他会话',
  'auth.totp_enable': '开启两步验证',
  'auth.totp_disable': '关闭两步验证',
  'auth.totp_recovery_regenerate': '重生成恢复码',
  // 用户门户
  'portal.login': '门户登录',
  'portal.login_failed': '门户登录失败',
  'portal.logout': '门户退出',
  'portal.password_changed': '门户改密',
  'portal.sub_token_reset': '门户重置订阅',
  'portal.totp_enabled': '门户开启 2FA',
  'portal.totp_disabled': '门户关闭 2FA',
  // 节点与 Agent
  'agent.connect': 'Agent 上线',
  'agent.disconnect': 'Agent 离线',
  'agent_releases.check': '检查 Agent 更新',
  'node.create': '创建节点',
  'node.update': '更新节点',
  'node.delete': '删除节点',
  'node.reset_token': '重置节点令牌',
  'node.resync': '重发节点配置',
  'node.upgrade': '升级节点',
  'node.batch_upgrade': '批量升级节点',
  'node.diag': '节点诊断',
  'node.logs_view': '查看节点日志',
  'node.quota_reset': '重置节点额度',
  'node.address_auto_fill': '自动填充节点地址',
  // 用户与套餐
  'user.create': '创建用户',
  'user.update': '更新用户',
  'user.delete': '删除用户',
  'user.portal_update': '更新门户设置',
  'user.reset_credentials': '重置协议凭据',
  'user.reset_sub_token': '重置订阅令牌',
  'user.kick_ip': '踢出在线 IP',
  'user.access_query': '查询访问记录',
  'user.access_export': '导出访问记录',
  'access.stats_query': '查询访问统计',
  'plan.create': '创建套餐',
  'plan.update': '更新套餐',
  'plan.delete': '删除套餐',
  'plan.sync': '同步套餐实例',
  'user_plan.create': '开通用户套餐',
  'user_plan.update': '修改用户套餐',
  'user_plan.delete': '删除用户套餐',
  'user_plan.renew': '续期用户套餐',
  'user_plan.add_traffic': '追加套餐流量',
  'user_plan.reset_usage': '清零套餐用量',
  // 入站、转发、连接
  'inbound.create': '创建入站',
  'inbound.update': '更新入站',
  'inbound.delete': '删除入站',
  'forward.create': '创建转发',
  'forward.update': '更新转发',
  'forward.delete': '删除转发',
  'forward.convert_to_relay': '关联入站转发',
  'relay.create': '创建入站转发',
  'conn.kill': '断开连接',
  // 证书与 DNS
  'cert.create': '创建证书',
  'cert.upload': '上传证书',
  'cert.selfsigned': '生成自签证书',
  'cert.acme': 'ACME 申请证书',
  'cert.update': '更新证书',
  'cert.delete': '删除证书',
  'acme.settings_update': '更新 ACME 设置',
  'dns_credential.create': '添加 DNS 凭据',
  'dns_credential.update': '更新 DNS 凭据',
  'dns_credential.delete': '删除 DNS 凭据',
  // 出站与分流
  'outbound.create': '创建出站',
  'outbound.update': '更新出站',
  'outbound.delete': '删除出站',
  'outbound.test': '测试出站',
  'outbound.warp_auto_create': '自动创建 WARP',
  'outbound.warp_import': '导入 WARP 凭据',
  'outbound.warp_register': '注册 WARP 账户',
  'route_set.create': '创建路由方案',
  'route_set.update': '更新路由方案',
  'route_set.delete': '删除路由方案',
  'route_set.apply_template': '套用路由模板',
  'geodata.settings_update': '更新 GeoData 设置',
  'geodata.update': '更新 GeoData',
  // 访问控制、IP 屏蔽、订阅安全、端口防护
  'access_rule.create': '创建访问规则',
  'access_rule.update': '更新访问规则',
  'access_rule.delete': '删除访问规则',
  'access_rule.reorder': '调整规则排序',
  'ip_block.create': '添加 IP 屏蔽',
  'ip_block.update': '更新 IP 屏蔽',
  'ip_block.delete': '删除 IP 屏蔽',
  'ip_block.settings': '更新自动屏蔽设置',
  'ip_block.candidate_delete': '处理待确认 IP',
  'ip_block.candidate_clear': '清空待确认 IP',
  'ip_list.create': '创建 IP 名单',
  'ip_list.update': '更新 IP 名单',
  'ip_list.delete': '删除 IP 名单',
  'ip_list.refresh': '刷新 IP 名单',
  'kicked_ip.delete': '取消踢出 IP',
  'sub_ban.create': '添加订阅封禁',
  'sub_ban.delete': '解除订阅封禁',
  'sub_security.ban': '自动封禁订阅 IP',
  'sub_security.ban_add': '封禁订阅 IP',
  'sub_security.ban_remove': '解封订阅 IP',
  'settings.sub_security_update': '更新订阅安全',
  'port_guard.update': '修改端口防护',
  'port_guard.confirm': '确认端口防护',
  'port_guard.rollback': '恢复端口防护',
  // 探测、告警、备份、系统
  'probe.reality': '探测 REALITY 目标',
  'probe_settings.update': '更新探测参数',
  'probe_target.create': '添加探测目标',
  'probe_target.update': '更新探测目标',
  'probe_target.delete': '删除探测目标',
  'alert_channel.create': '新增告警渠道',
  'alert_channel.update': '更新告警渠道',
  'alert_channel.delete': '删除告警渠道',
  'alert_channel.test': '测试告警渠道',
  'alert_rule.update': '更新告警规则',
  'backup.create': '手动备份',
  'backup.auto': '自动备份',
  'backup.delete': '删除备份',
  'backup.download': '下载备份',
  'backup.restore': '恢复备份',
  'backup.remote_restore': '远程恢复备份',
  'backup.remote_upload': '上传远程备份',
  'backup.settings_update': '更新备份设置',
  'backup.remote_settings_update': '更新远程备份设置',
  'config_history.rollback': '回滚配置快照',
  'ipgeo.update': '更新 IP 归属地库',
  'settings.update': '更新系统设置',
  'settings.status_page': '更新首页伪装',
  'system.update_ignore': '忽略版本更新',
}

function formatActionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action
}

function formatActorLabel(actor: string): string {
  if (!actor) return 'system'
  if (actor.startsWith('portal:')) return `门户 · ${actor.slice(7)}`
  if (actor === 'system') return '系统'
  return actor
}

function summarizeDetail(detail: Record<string, unknown>, expanded = false): string {
  const entries = Object.entries(detail ?? {})
  if (!entries.length) return '—'
  return entries
    .map(([k, v]) => {
      const raw = typeof v === 'object' ? JSON.stringify(v) : String(v)
      const val = !expanded && (k === 'ua' || k === 'user_agent') ? formatShortUA(raw) : raw
      return `${k}=${val}`
    })
    .join(' · ')
}

export function AuditLogsPage() {
  const [tab, setTab] = useUrlParam<'audit' | 'events'>('tab', 'audit', ['audit', 'events'] as const)
  const [limit, setLimit] = useUrlIntParam('limit', 50, 20)
  const [expandedId, setExpandedId] = useState<number | null>(null)
  const { data: logs = [], isLoading, isError, error, refetch, isFetching } = useAuditLogs(limit)

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-[22px] font-bold tracking-[-0.025em]">日志中心</h1>
          <p className="mt-1 text-[13px] text-muted-foreground">管理员操作审计与套餐/安全系统事件</p>
        </div>
        {tab === 'audit' && (
          <Button variant="outline" onClick={() => void refetch()} disabled={isFetching}>
            <RefreshCw className={isFetching ? 'animate-spin' : ''} />
            刷新
          </Button>
        )}
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        items={[
          { value: 'audit', label: '操作审计', badge: logs.length },
          { value: 'events', label: '系统事件' },
        ]}
      />

      {tab === 'events' ? (
        <EventsTab />
      ) : isLoading && logs.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            {[0, 1, 2, 3, 4].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </CardContent>
        </Card>
      ) : isError ? (
        <ErrorState
          title="加载审计日志失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={() => void refetch()}
        />
      ) : logs.length === 0 ? (
        <Card>
          <CardContent className="p-0">
            <EmptyState icon={<FileText />} title="暂无操作审计记录" description="管理员登录、变更节点或入站后将自动记录在此。" />
          </CardContent>
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
            <span className="text-[13px] font-medium text-foreground">
              最近 {logs.length} 条操作审计记录
            </span>
            <span className="text-[12px] text-muted-foreground">点击任意行可展开/收起完整详情</span>
          </div>
          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[152px] whitespace-nowrap">时间</TableHead>
                  <TableHead className="w-[116px] whitespace-nowrap">操作者</TableHead>
                  <TableHead className="w-[156px] whitespace-nowrap">动作</TableHead>
                  <TableHead className="w-[140px]">目标</TableHead>
                  <TableHead>详情</TableHead>
                  <TableHead className="w-[188px]">来源 IP</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logs.map((a: AuditLogItem) => {
                  const fullDetailStr = summarizeDetail(a.detail, true)
                  const shortDetailStr = summarizeDetail(a.detail, false)
                  const isExpanded = expandedId === a.id
                  return (
                    <TableRow
                      key={a.id}
                      className="cursor-pointer"
                      onClick={() => setExpandedId(isExpanded ? null : a.id)}
                    >
                      <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                        {fmtTime(a.created_at, 'full')}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-[12.5px]" title={a.actor}>
                        {formatActorLabel(a.actor)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <Badge title={a.action}>{formatActionLabel(a.action)}</Badge>
                      </TableCell>
                      <TableCell className="font-semibold">
                        <TruncateCell text={a.target || '—'} />
                      </TableCell>
                      <TableCell>
                        <div
                          title={fullDetailStr}
                          className={
                            isExpanded
                              ? 'tabular-mono text-[12px] text-muted-foreground break-all whitespace-pre-wrap'
                              : 'tabular-mono line-clamp-2 text-[12px] text-muted-foreground break-all'
                          }
                        >
                          {isExpanded ? fullDetailStr : shortDetailStr}
                        </div>
                      </TableCell>
                      <TableCell className="text-muted-foreground">
                        <IpWithGeo ip={a.ip} />
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2.5 p-3.5 md:hidden">
            {logs.map((a) => (
              <div key={a.id} className="flex flex-col gap-1.5 rounded-[10px] border border-border p-3">
                <div className="flex items-center justify-between gap-2">
                  <strong className="min-w-0 truncate text-[13px]">{a.target || formatActorLabel(a.actor)}</strong>
                  <Badge className="shrink-0" title={a.action}>
                    {formatActionLabel(a.action)}
                  </Badge>
                </div>
                <div className="tabular-mono line-clamp-2 text-[12px] text-foreground-secondary break-all">
                  {summarizeDetail(a.detail)}
                </div>
                <div className="tabular-mono flex flex-wrap items-center justify-between gap-1 text-[11px] text-muted-foreground">
                  <span className="inline-flex flex-wrap items-center gap-1" title={a.actor}>
                    <span>{formatActorLabel(a.actor)} ·</span>
                    <IpWithGeo ip={a.ip} inline />
                  </span>
                  <span>{fmtTime(a.created_at, 'full')}</span>
                </div>
              </div>
            ))}
          </div>

          {logs.length >= limit && (
            <div className="border-t border-border p-3 text-center">
              <Button variant="outline" size="sm" onClick={() => setLimit((v) => v + 50)}>
                加载更多
              </Button>
            </div>
          )}
        </Card>
      )}
    </div>
  )
}
