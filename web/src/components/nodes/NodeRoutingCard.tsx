import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Loader2, Sparkles } from 'lucide-react'
import { toast } from 'sonner'
import { useUpdateNode, type NodeItem } from '@/api/nodes'
import { formatRoutingError, useRouteSets } from '@/api/routing'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Select, type SelectOption } from '@/components/ui/select'

export function NodeRoutingCard({ node }: { node: NodeItem }) {
  const routeSetsQ = useRouteSets()
  const updateNode = useUpdateNode(node.id)
  const routeSets = useMemo(() => routeSetsQ.data ?? [], [routeSetsQ.data])

  const currentVal = node.route_set_id ? String(node.route_set_id) : '0'
  const [selected, setSelected] = useState(currentVal)
  const dirty = selected !== currentVal
  const prevServerRef = useRef(currentVal)
  useUnsavedGuard(dirty)

  useEffect(() => {
    if (prevServerRef.current !== currentVal) {
      prevServerRef.current = currentVal
      setSelected(currentVal)
    }
  }, [currentVal])

  const options: SelectOption[] = useMemo(
    () => [
      { value: '0', label: '不绑定（默认全部直连）' },
      ...routeSets.map((rs) => ({
        value: String(rs.id),
        label: rs.name,
        badge: `${rs.rules?.length ?? 0} 条规则`,
      })),
    ],
    [routeSets],
  )

  const handleSave = async () => {
    const nextId = Number(selected) || 0
    try {
      await updateNode.mutateAsync({ route_set_id: nextId })
      toast.success(nextId > 0 ? '已绑定路由方案并下发至服务器' : '已解除该服务器的路由方案绑定')
    } catch (err) {
      toast.error(formatRoutingError(err))
    }
  }

  const warpStatuses = node.warp_statuses ?? []

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>出站与分流方案</span>
            {node.route_set_id ? (
              <Badge variant="teal">已绑定</Badge>
            ) : (
              <Badge variant="default">未绑定</Badge>
            )}
            {dirty && <Badge variant="warning">有未保存修改</Badge>}
          </CardTitle>
          <CardDescription>
            为该服务器选择路由分流方案，并查看该服务器的自动 WARP 账户状态
          </CardDescription>
        </div>
        <Link to="/routing" className="text-[12px] text-primary-ink hover:underline">
          管理出站与方案 →
        </Link>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <Select
            value={selected}
            onChange={setSelected}
            options={options}
            className="min-w-[240px]"
            ariaLabel="选择服务器路由方案"
          />
          {dirty && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={updateNode.isPending}
              onClick={() => setSelected(currentVal)}
            >
              撤销
            </Button>
          )}
          <Button
            variant="default"
            size="sm"
            disabled={!dirty || updateNode.isPending}
            onClick={() => void handleSave()}
          >
            {updateNode.isPending ? '保存中…' : '保存'}
          </Button>
        </div>

        {warpStatuses.length > 0 && (
          <div className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/30 p-3">
            <div className="flex items-center gap-1.5 text-[12px] font-semibold text-foreground">
              <Sparkles className="size-3.5 text-primary-ink" />
              <span>本服务器 WARP 账户状态（{warpStatuses.length}）</span>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {warpStatuses.map((ws) => (
                <div
                  key={ws.outbound_id}
                  className="flex flex-col gap-1 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-foreground">
                      {ws.outbound_name || ws.outbound_tag}{' '}
                      <span className="tabular-mono text-[11px] text-muted-foreground">
                        ({ws.outbound_tag})
                      </span>
                    </span>
                    {ws.status === 'ready' ? (
                      <Badge variant="success">已就绪</Badge>
                    ) : ws.status === 'pending' ? (
                      <Badge variant="info">
                        <Loader2 className="size-3 animate-spin" />
                        注册中
                      </Badge>
                    ) : (
                      <Badge variant="destructive">注册失败</Badge>
                    )}
                  </div>
                  {ws.error ? (
                    <div className="text-[11.5px] text-destructive break-all">{ws.error}</div>
                  ) : null}
                </div>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
