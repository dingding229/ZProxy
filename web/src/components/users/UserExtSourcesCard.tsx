import { FileCode2, Layers, Link2 } from 'lucide-react'
import { toast } from 'sonner'
import { useAdminUserExtSources, type ExtAllowedMode } from '@/api/extSources'
import { useUpdateUser, type UserDetail } from '@/api/users'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

const ALLOWED_OPTIONS: Array<{ value: ExtAllowedMode; label: string }> = [
  { value: 'inherit', label: '跟随全局设置' },
  { value: 'allow', label: '允许使用（覆写）' },
  { value: 'deny', label: '禁止使用（覆写）' },
]

export function UserExtSourcesCard({ user }: { user: UserDetail }) {
  const updateMut = useUpdateUser(user.id)
  const sourcesQ = useAdminUserExtSources(user.id, true)
  const sources = sourcesQ.data ?? []

  const handleAllowedChange = async (next: string) => {
    const mode = next as ExtAllowedMode
    if (mode === user.ext_sources_allowed) return
    try {
      await updateMut.mutateAsync({ ext_sources_allowed: mode })
      toast.success('已更新该用户的外部订阅权限')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '更新外部订阅权限失败')
    }
  }

  return (
    <Card>
      <CardHeader className="flex-wrap gap-3">
        <div className="min-w-0">
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>外部订阅（只读）</span>
            <Badge variant={user.ext_merge_enabled ? 'success' : 'default'}>
              {user.ext_merge_enabled
                ? `已开启合并（${user.ext_merge_position === 'before' ? 'ZProxy 之前' : 'ZProxy 之后'}）`
                : '未开启合并'}
            </Badge>
          </CardTitle>
          <CardDescription>
            控制该用户在门户使用外部订阅合并的权限，并查看其已配置的来源摘要（订阅 URL 仅显示主机名，路径与令牌已脱敏）
          </CardDescription>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <Label className="whitespace-nowrap text-[12px] text-muted-foreground">用户权限</Label>
          <Select
            value={user.ext_sources_allowed ?? 'inherit'}
            onChange={(v) => void handleAllowedChange(v)}
            disabled={updateMut.isPending}
            className="w-[160px]"
            ariaLabel="外部订阅用户权限"
            options={ALLOWED_OPTIONS}
          />
        </div>
      </CardHeader>

      <CardContent>
        {sourcesQ.isLoading ? (
          <Skeleton className="h-28 w-full" />
        ) : sourcesQ.isError ? (
          <ErrorState
            title="加载外部订阅来源失败"
            message={sourcesQ.error instanceof Error ? sourcesQ.error.message : '请稍后重试'}
            onRetry={() => void sourcesQ.refetch()}
          />
        ) : sources.length === 0 ? (
          <EmptyState
            icon={<Layers />}
            title="该用户暂未添加外部订阅来源"
            description="用户在门户添加外部订阅链接或手动节点后，此处将展示脱敏后的来源状态。"
          />
        ) : (
          <div className="rounded-[8px] border border-border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>来源名称</TableHead>
                  <TableHead className="w-[1%]">类型</TableHead>
                  <TableHead>主机名（脱敏）</TableHead>
                  <TableHead className="w-[1%]">节点 / 跳过 / 已移除</TableHead>
                  <TableHead className="w-[1%]">状态</TableHead>
                  <TableHead className="w-[1%]">最后拉取</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sources.map((src) => (
                  <TableRow key={src.id}>
                    <TableCell className="font-medium text-foreground">
                      <div className="flex items-center gap-1.5">
                        <span className="max-w-[200px] truncate" title={src.name}>
                          {src.name}
                        </span>
                        {!src.enabled && <Badge variant="default">停用</Badge>}
                      </div>
                    </TableCell>
                    <TableCell className="w-[1%] whitespace-nowrap">
                      <Badge variant="default">
                        {src.kind === 'url' ? (
                          <>
                            <Link2 className="size-3" />
                            订阅链接
                          </>
                        ) : (
                          <>
                            <FileCode2 className="size-3" />
                            手动节点
                          </>
                        )}
                      </Badge>
                    </TableCell>
                    <TableCell className="tabular-mono max-w-[200px] truncate text-[12px] text-muted-foreground">
                      {src.kind === 'url' ? src.url_host || '—' : '手动输入'}
                    </TableCell>
                    <TableCell className="tabular-mono w-[1%] whitespace-nowrap text-[12.5px]">
                      <span className="font-medium text-foreground">{src.node_count}</span>
                      <span className="ml-1 text-muted-foreground">/ 已移除 {src.removed_count}</span>
                      {src.skipped_count > 0 && (
                        <span className="ml-1 text-warning">/ 跳过 {src.skipped_count}</span>
                      )}
                    </TableCell>
                    <TableCell className="w-[1%] whitespace-nowrap">
                      {src.last_status === 'ok' ? (
                        <Badge variant="success">正常</Badge>
                      ) : src.last_status === 'error' ? (
                        <Badge variant="destructive" title={src.last_error || undefined}>
                          失败
                        </Badge>
                      ) : (
                        <Badge variant="default">待拉取</Badge>
                      )}
                    </TableCell>
                    <TableCell className="tabular-mono w-[1%] whitespace-nowrap text-[12px] text-muted-foreground">
                      {src.last_fetch_at > 0 ? fmtTime(src.last_fetch_at) : '—'}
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
