import { History } from 'lucide-react'
import { countryCodeToFlag, type SubFetchIP, type SubIPsWindow, type SubLeakRisk } from '@/api/subLeak'
import type { SubFetch } from '@/api/subscriptions'
import { fmtTime } from '@/lib/format'
import { Badge } from '@/components/ui/badge'
import { EmptyState } from '@/components/ui/empty-state'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SegmentedControl } from '@/components/ui/tabs'
import { IpWithGeo } from '@/components/IpWithGeo'

export function UserSubSourcesTab({
  subIPWindow,
  onWindowChange,
  subIPs,
  subRisk,
  isLoading,
  isError,
  error,
  onRetry,
}: {
  subIPWindow: SubIPsWindow
  onWindowChange: (w: SubIPsWindow) => void
  subIPs: SubFetchIP[]
  subRisk?: SubLeakRisk
  isLoading: boolean
  isError: boolean
  error: unknown
  onRetry: () => void
}) {
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted-foreground">
          <span>统计窗口：</span>
          <SegmentedControl
            value={subIPWindow}
            onChange={onWindowChange}
            items={[
              { value: '24h', label: '24 小时' },
              { value: '7d', label: '7 天' },
              { value: '30d', label: '30 天' },
            ]}
          />
        </div>
        {subRisk && (
          <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
            <Badge variant={subRisk.risk === 'warn' ? 'warning' : 'success'}>
              {subRisk.risk === 'warn' ? '疑似泄露' : '正常'}
            </Badge>
            <span className="tabular-mono text-muted-foreground">
              近 {subRisk.window_hours}h：{subRisk.distinct_ips} IP / {subRisk.distinct_countries} 国家
              {subRisk.via_node_count > 0 ? `（已排除 ${subRisk.via_node_count} 经服务器）` : ''}
            </span>
          </div>
        )}
      </div>

      {isLoading ? (
        <div className="flex flex-col gap-2">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
        </div>
      ) : isError ? (
        <ErrorState
          title="加载拉取来源失败"
          message={error instanceof Error ? error.message : '请稍后重试'}
          onRetry={onRetry}
        />
      ) : subIPs.length === 0 ? (
        <EmptyState
          icon={<History />}
          title="该时间窗口内暂无拉取来源"
          description="客户端拉取该用户订阅后，将按来源 IP 聚合展示国家/地区、次数、UA 与是否经服务器。"
        />
      ) : (
        <>
          <div className="hidden overflow-x-auto md:block">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>来源 IP</TableHead>
                  <TableHead className="w-[100px]">国家/地区</TableHead>
                  <TableHead className="w-[72px] text-right">次数</TableHead>
                  <TableHead className="w-[152px]">首次 / 最近</TableHead>
                  <TableHead>User-Agent</TableHead>
                  <TableHead className="w-[88px]">标记</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {subIPs.map((row) => {
                  const flag = countryCodeToFlag(row.country_code)
                  return (
                    <TableRow key={row.ip}>
                      <TableCell className="tabular-mono whitespace-nowrap font-medium">
                        {row.ip}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-[12px]">
                        {row.country_code ? (
                          <span>
                            {flag ? `${flag} ` : ''}
                            {row.country_code}
                          </span>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="tabular-mono text-right font-medium">
                        {row.count}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-[11px]">
                        <div>{fmtTime(row.last_seen, 'full')}</div>
                        <div className="text-muted-foreground">
                          首次：{fmtTime(row.first_seen, 'full')}
                        </div>
                      </TableCell>
                      <TableCell
                        className="tabular-mono max-w-[260px] truncate text-[12px] text-muted-foreground"
                        title={row.last_ua}
                      >
                        {row.last_ua || '—'}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {row.via_node ? (
                          <Badge variant="info" className="text-[11px]">
                            经服务器
                          </Badge>
                        ) : (
                          <span className="text-[12px] text-muted-foreground">直连</span>
                        )}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>

          <div className="flex flex-col gap-2 md:hidden">
            {subIPs.map((row) => {
              const flag = countryCodeToFlag(row.country_code)
              return (
                <div
                  key={row.ip}
                  className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-card p-3 text-[12px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="tabular-mono font-semibold text-foreground">
                      {flag ? `${flag} ` : ''}
                      {row.ip}
                      {row.country_code ? ` (${row.country_code})` : ''}
                    </span>
                    <div className="flex items-center gap-1">
                      {row.via_node && (
                        <Badge variant="info" className="text-[10px]">
                          经服务器
                        </Badge>
                      )}
                      <Badge className="tabular-mono text-[10px]">{row.count} 次</Badge>
                    </div>
                  </div>
                  <div className="tabular-mono text-[11px] text-muted-foreground">
                    最近：{fmtTime(row.last_seen, 'full')} · 首次：{fmtTime(row.first_seen, 'full')}
                  </div>
                  <div className="tabular-mono truncate text-[11px] text-muted-foreground">
                    {row.last_ua || '—'}
                  </div>
                </div>
              )
            })}
          </div>
        </>
      )}
    </div>
  )
}

export function UserSubFetchesTab({ fetches }: { fetches: SubFetch[] }) {
  if (fetches.length === 0) {
    return (
      <div className="rounded-[8px] border border-dashed border-border bg-muted/30">
        <EmptyState
          className="py-8"
          icon={<History />}
          title="暂无拉取记录"
          description="客户端使用订阅链接拉取配置后，此处将保留最近 20 次拉取的时间、来源 IP、目标格式与 User-Agent。"
        />
      </div>
    )
  }

  return (
    <div>
      <div className="hidden overflow-hidden rounded-[8px] border border-border md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>拉取时间</TableHead>
              <TableHead>来源 IP</TableHead>
              <TableHead>输出格式</TableHead>
              <TableHead>User-Agent</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {fetches.map((f) => (
              <TableRow key={f.id}>
                <TableCell className="whitespace-nowrap text-[12px]">
                  <div>{fmtTime(f.fetched_at, 'full')}</div>
                  <div className="text-[11px] text-muted-foreground">
                    {fmtTime(f.fetched_at, 'relative')}
                  </div>
                </TableCell>
                <TableCell className="whitespace-nowrap">
                  <IpWithGeo ip={f.ip} />
                </TableCell>
                <TableCell className="whitespace-nowrap">
                  <Badge className="tabular-mono text-[11px]">{f.target}</Badge>
                </TableCell>
                <TableCell
                  className="tabular-mono max-w-[320px] truncate text-[12px] text-muted-foreground"
                  title={f.user_agent}
                >
                  {f.user_agent || '—'}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>

      <div className="flex flex-col gap-2 md:hidden">
        {fetches.map((f) => (
          <div
            key={f.id}
            className="flex flex-col gap-1.5 rounded-[8px] border border-border bg-card p-3 text-[12px]"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-foreground">
                {fmtTime(f.fetched_at, 'full')}
              </span>
              <Badge className="tabular-mono text-[10px]">{f.target}</Badge>
            </div>
            <div>
              <IpWithGeo ip={f.ip} />
            </div>
            <div className="tabular-mono truncate text-[11px] text-muted-foreground">
              {f.user_agent || '—'}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
