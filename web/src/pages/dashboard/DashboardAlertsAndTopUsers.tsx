import { Link } from '@tanstack/react-router'
import { CheckCircle2 } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import { fmtBytes, fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Progress } from '@/components/ui/progress'

export interface TopUserTrafficItem {
  user_id: number
  name: string
  today_up: number
  today_down: number
}

export function DashboardAlertsAndTopUsers({
  offlineNodes,
  laggingNodes,
  topUsers,
  maxUserToday,
}: {
  offlineNodes: NodeItem[]
  laggingNodes: NodeItem[]
  topUsers: TopUserTrafficItem[]
  maxUserToday: number
}) {
  const attentionCount = offlineNodes.length + laggingNodes.length

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle>待处理事项</CardTitle>
          <Badge variant={attentionCount > 0 ? 'warning' : 'success'}>
            {attentionCount > 0 ? `${attentionCount} 项` : '无异常'}
          </Badge>
        </CardHeader>
        <CardContent className="flex flex-col gap-2.5">
          {attentionCount === 0 ? (
            <div className="flex items-center gap-2.5 rounded-[6px] border border-success-border bg-success-soft px-3.5 py-3 text-[13px] text-success">
              <CheckCircle2 className="size-4 shrink-0" />
              <span>全部节点在线且配置已同步</span>
            </div>
          ) : (
            <>
              {offlineNodes.map((n) => (
                <div
                  key={`off-${n.id}`}
                  className="flex items-start justify-between gap-3 rounded-[6px] border border-destructive-border bg-destructive-soft px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-foreground">{n.name} 已离线</div>
                    <div className="mt-0.5 text-[12px] text-foreground-secondary">
                      最近心跳 {fmtTime(n.last_seen_at, 'relative')}
                    </div>
                  </div>
                  <Link
                    to="/nodes/$nodeId"
                    params={{ nodeId: String(n.id) }}
                    className="inline-flex h-[26px] shrink-0 items-center rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                  >
                    排查
                  </Link>
                </div>
              ))}
              {laggingNodes.map((n) => (
                <div
                  key={`lag-${n.id}`}
                  className="flex items-start justify-between gap-3 rounded-[6px] border border-warning-border bg-warning-soft px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-foreground">{n.name} 配置未同步</div>
                    <div className="mt-0.5 text-[12px] text-foreground-secondary">
                      节点尚未应用最新配置
                    </div>
                  </div>
                  <Link
                    to="/nodes/$nodeId"
                    params={{ nodeId: String(n.id) }}
                    className="inline-flex h-[26px] shrink-0 items-center rounded-[6px] border border-border-strong bg-card px-2 text-[12px] font-medium text-foreground no-underline hover:bg-accent"
                  >
                    查看
                  </Link>
                </div>
              ))}
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>今日用量 Top 用户</CardTitle>
          <Link to="/traffic" className="text-[12px] text-primary-ink hover:underline">
            详细分析 →
          </Link>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {topUsers.length === 0 ? (
            <p className="m-0 py-4 text-center text-[13px] text-muted-foreground">暂无用户流量记录</p>
          ) : (
            topUsers.map((u) => {
              const total = u.today_up + u.today_down
              const pct = (total / maxUserToday) * 100
              return (
                <Link
                  key={u.user_id}
                  to="/users/$userId"
                  params={{ userId: String(u.user_id) }}
                  className="block text-inherit no-underline hover:no-underline"
                >
                  <div className="mb-1.5 flex items-center justify-between gap-2 text-[13px]">
                    <span className="truncate font-semibold text-foreground">{u.name}</span>
                    <span className="tabular-mono shrink-0 font-medium text-foreground">
                      {fmtBytes(total)}
                    </span>
                  </div>
                  <Progress value={pct} />
                </Link>
              )
            })
          )}
        </CardContent>
      </Card>
    </div>
  )
}
