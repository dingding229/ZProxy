import { Info } from 'lucide-react'
import { useMeta } from '@/api/meta'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'

function fmtVersionLabel(v?: string): string {
  const s = (v ?? '').trim()
  if (!s) return '—'
  if (s === 'dev' || s.startsWith('v') || s.startsWith('edge-')) return s
  return `v${s}`
}

export function AboutSection() {
  const metaQ = useMeta()
  const meta = metaQ.data

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex items-center gap-2">
            <Info className="size-4" />
            <span>关于 ZProxy</span>
          </CardTitle>
          <CardDescription>主控版本、通信协议与内置 Agent 发行包信息</CardDescription>
        </div>
        {meta?.version ? (
          <Badge variant="teal" className="tabular-mono">
            {fmtVersionLabel(meta.version)}
          </Badge>
        ) : null}
      </CardHeader>

      <CardContent>
        {metaQ.isLoading ? (
          <Skeleton className="h-14 w-full" />
        ) : !meta ? (
          <div className="text-[12.5px] text-muted-foreground">
            主控未返回版本元数据（需后端提供 <span className="tabular-mono">GET /api/meta</span>）。
          </div>
        ) : (
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-[8px] border border-border bg-muted/30 p-3">
              <div className="text-[11px] text-muted-foreground">主控版本</div>
              <div className="tabular-mono mt-1 text-[14px] font-semibold text-foreground">
                {fmtVersionLabel(meta.version)}
              </div>
            </div>
            <div className="rounded-[8px] border border-border bg-muted/30 p-3">
              <div className="text-[11px] text-muted-foreground">协议版本</div>
              <div className="tabular-mono mt-1 text-[14px] font-semibold text-foreground">
                {meta.protocol_version ? `v${meta.protocol_version}` : '—'}
              </div>
            </div>
            <div className="rounded-[8px] border border-border bg-muted/30 p-3">
              <div className="text-[11px] text-muted-foreground">内置 Agent 版本</div>
              <div className="tabular-mono mt-1 text-[14px] font-semibold text-foreground">
                {fmtVersionLabel(meta.bundled_agent_version)}
              </div>
            </div>
            <div className="rounded-[8px] border border-border bg-muted/30 p-3">
              <div className="text-[11px] text-muted-foreground">构建时间</div>
              <div className="tabular-mono mt-1 text-[13px] font-medium text-foreground">
                {meta.build_time || '—'}
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
