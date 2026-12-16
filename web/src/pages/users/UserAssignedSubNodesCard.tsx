import { useMemo } from 'react'
import { Link } from '@tanstack/react-router'
import { ListTree } from 'lucide-react'
import type { SubNode } from '@/api/subNodes'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import {
  formatUserSubNodeDisplayName,
  formatUserSubNodeEndpoint,
  formatUserSubNodeRoute,
  sortUserSubNodes,
} from './userSubNodeFormat'

export function UserAssignedSubNodesCard({
  assignedSubNodes,
  hasPlans,
  hasActivePlan,
  inboundsLoading,
  inboundsError,
  inboundsErrorObj,
  onRefetchInbounds,
}: {
  assignedSubNodes: SubNode[]
  hasPlans: boolean
  hasActivePlan: boolean
  inboundsLoading: boolean
  inboundsError: boolean
  inboundsErrorObj: unknown
  onRefetchInbounds: () => Promise<unknown>
}) {
  const orderedSubNodes = useMemo(() => sortUserSubNodes(assignedSubNodes), [assignedSubNodes])

  return (
    // lg 双列时高度跟随左侧「流量分布」卡，节点较多时在卡片内滚动，避免左卡出现大块空白。
    <Card className="flex flex-col lg:h-0 lg:min-h-full">
      <CardHeader className="shrink-0">
        <div>
          <CardTitle>包含订阅节点（{orderedSubNodes.length}）</CardTitle>
          <CardDescription>
            由生效中套餐勾选的订阅节点并集决定；全局隐藏的节点不会出现在用户订阅中
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="lg:min-h-0 lg:flex-1 lg:overflow-y-auto">
        {inboundsLoading ? (
          <div className="flex flex-col divide-y divide-border">
            {[0, 1, 2].map((i) => (
              <div key={i} className="py-3 first:pt-0 last:pb-0">
                <Skeleton className="h-11 w-full" />
              </div>
            ))}
          </div>
        ) : inboundsError ? (
          <ErrorState
            title="加载订阅节点失败"
            message={inboundsErrorObj instanceof Error ? inboundsErrorObj.message : '请稍后重试'}
            onRetry={() => void onRefetchInbounds()}
          />
        ) : orderedSubNodes.length === 0 ? (
          <EmptyState
            className="py-8"
            icon={<ListTree />}
            title={
              !hasPlans
                ? '未绑定套餐 → 无节点'
                : !hasActivePlan
                  ? '套餐已过期 / 不可用 → 无节点'
                  : '生效套餐暂未包含订阅节点'
            }
            description={
              !hasPlans
                ? '请先在下方「用户套餐」卡片中为该用户开通套餐，凭据与订阅节点才会下发。'
                : !hasActivePlan
                  ? '当前没有处于生效状态的套餐（可能已过期、用尽或暂停），订阅为空且服务器无该用户凭据。'
                  : '请前往「套餐」页面为对应套餐勾选订阅节点。'
            }
          />
        ) : (
          <div className="divide-y divide-border" data-testid="user-assigned-sub-nodes">
            {orderedSubNodes.map((sn) => {
              const displayName = formatUserSubNodeDisplayName(sn)
              const route = formatUserSubNodeRoute(sn)
              const { endpoint, copyable, portModeLabel } = formatUserSubNodeEndpoint(sn)
              return (
                <div
                  key={sn.id}
                  data-testid={`user-sub-node-row-${sn.id}`}
                  data-kind={sn.kind}
                  className="group relative -mx-2 flex flex-col gap-2 rounded-[6px] px-2 py-3 transition-colors first:pt-2 last:pb-2 hover:bg-muted/50 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                >
                  {/* 左侧两行：第一行订阅名 + 异常状态；第二行类型/协议/路径 */}
                  <div className="min-w-0 flex-1 flex flex-col gap-1">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <Link
                        to="/inbounds/$inboundId"
                        params={{ inboundId: String(sn.inbound_id) }}
                        title={displayName}
                        className="min-w-0 truncate text-[13.5px] font-semibold text-foreground transition-colors group-hover:text-primary after:absolute after:inset-0 after:content-[''] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40 focus-visible:rounded-[4px]"
                      >
                        {displayName}
                      </Link>
                      {!sn.visible && (
                        <Badge variant="warning" className="relative z-10 shrink-0 text-[10.5px]">
                          全局隐藏
                        </Badge>
                      )}
                    </div>
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-[11.5px] text-muted-foreground">
                      <Badge
                        variant={
                          sn.kind === 'direct'
                            ? 'teal'
                            : sn.kind === 'external'
                              ? 'warning'
                              : 'default'
                        }
                        className="shrink-0 px-1.5 py-0 text-[10.5px] leading-4"
                      >
                        {sn.kind === 'direct' ? '直连' : sn.kind === 'external' ? '外部' : '中转'}
                      </Badge>
                      <ProtocolBadge protocol={sn.protocol} />
                      <span className="min-w-0 truncate" title={route}>
                        {route}
                      </span>
                    </div>
                  </div>

                  {/* 右侧两行（窄屏自动移至左侧下方左对齐）：第一行地址:端口 + 复制；第二行端口模式 */}
                  <div className="flex shrink-0 flex-col items-start gap-1 sm:items-end">
                    <div className="flex max-w-full items-center gap-1.5">
                      <span
                        className="tabular-mono max-w-full truncate text-[12.5px] text-foreground"
                        title={endpoint}
                      >
                        {endpoint}
                      </span>
                      {copyable && (
                        <CopyButton
                          value={endpoint}
                          label="节点地址"
                          size="xs"
                          variant="outline"
                          aria-label={`复制 ${displayName} 地址`}
                          className="relative z-10 h-6 px-2 text-[11px]"
                        />
                      )}
                    </div>
                    <span className="text-[11.5px] text-muted-foreground">{portModeLabel}</span>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
