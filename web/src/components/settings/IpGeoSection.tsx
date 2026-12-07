import { ExternalLink, Globe, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import { useUpdateSettings } from '@/api/settings'
import { useIpGeoInfo, useUpdateIpGeo } from '@/lib/ipgeo'
import { fmtBytes } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Skeleton } from '@/components/ui/skeleton'

export function IpGeoSection() {
  const infoQ = useIpGeoInfo()
  const updateGeoMut = useUpdateIpGeo()
  const updateSettingsMut = useUpdateSettings()

  const info = infoQ.data

  const handleToggleAutoUpdate = async () => {
    if (!info) return
    const next = !info.auto_update
    try {
      await updateSettingsMut.mutateAsync({ ipgeo_auto_update: next })
      void infoQ.refetch()
      toast.success(next ? '已开启 IP 归属地库自动更新' : '已关闭 IP 归属地库自动更新')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '更新设置失败')
    }
  }

  const handleUpdateNow = async () => {
    try {
      const updated = await updateGeoMut.mutateAsync()
      toast.success(`IP 归属地数据已更新（版本 ${updated.version || '最新'}）`)
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 502 || err.code === 'ipgeo_update_failed') {
          toast.error(`更新失败：${err.message}`)
        } else if (err.status === 503) {
          toast.error('IP 归属地服务未初始化')
        } else {
          toast.error(err.message)
        }
      } else {
        toast.error('更新 IP 归属地数据失败')
      }
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>IP 归属地与 ASN</CardTitle>
          <CardDescription>
            本地离线解析来源 IP 的国家/省市、运营商与 ASN 信息，不向第三方上报用户 IP
          </CardDescription>
        </div>
        <div className="flex items-center gap-2">
          {info && (
            <Badge variant={info.available ? 'success' : 'warning'}>
              {info.available ? '已就绪' : '不可用'}
            </Badge>
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={updateGeoMut.isPending}
            onClick={() => void handleUpdateNow()}
          >
            <RefreshCw className={updateGeoMut.isPending ? 'animate-spin' : ''} />
            {updateGeoMut.isPending ? '更新中...' : '立即更新'}
          </Button>
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        {infoQ.isLoading ? (
          <div className="flex flex-col gap-2.5">
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-20 w-full" />
          </div>
        ) : infoQ.isError || !info ? (
          <ErrorState
            title="无法加载 IP 归属地状态"
            message={infoQ.error instanceof Error ? infoQ.error.message : '请稍后重试'}
            onRetry={() => void infoQ.refetch()}
          />
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-[10px] border border-border bg-muted/40 p-4">
              <div className="flex items-start gap-3">
                <Globe className="mt-0.5 size-5 shrink-0 text-primary-ink" />
                <div>
                  <div className="text-[13px] font-semibold text-foreground">
                    当前数据版本：
                    <span className="tabular-mono">{info.version || '未加载'}</span>
                  </div>
                  <div className="mt-0.5 text-[12px] text-muted-foreground">
                    自动更新：每月自动检查并下载最新的 ip2region 与 DB-IP 数据文件
                    {info.cache_capacity > 0 && (
                      <>
                        {' · '}内存缓存{' '}
                        <span className="tabular-mono">
                          {info.cache_size}/{info.cache_capacity}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                <span className="text-[12px] text-muted-foreground">自动更新</span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={info.auto_update}
                  disabled={updateSettingsMut.isPending}
                  onClick={() => void handleToggleAutoUpdate()}
                  className={cn(
                    'relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full transition-colors cursor-pointer disabled:opacity-50',
                    info.auto_update ? 'bg-primary' : 'bg-border-strong',
                  )}
                >
                  <span
                    className={cn(
                      'inline-block size-4 rounded-full bg-white shadow transition-transform',
                      info.auto_update ? 'translate-x-[19px]' : 'translate-x-[3px]',
                    )}
                  />
                </button>
              </div>
            </div>

            {/* Sources & Attribution (CC BY 4.0 requires visible attribution) */}
            {info.sources.length > 0 && (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {info.sources.map((src) => (
                  <div
                    key={src.key}
                    className="flex flex-col justify-between gap-1.5 rounded-[8px] border border-border bg-card p-3 text-[12px]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-foreground">{src.name}</span>
                      <Badge variant={src.origin === 'unavailable' ? 'warning' : 'default'}>
                        {src.origin === 'downloaded'
                          ? '已更新'
                          : src.origin === 'bundled'
                            ? '内置'
                            : '未加载'}
                      </Badge>
                    </div>
                    <div className="tabular-mono text-[11px] text-muted-foreground">
                      版本 {src.version || '—'} · 日期 {src.date || '—'}
                      {src.size_bytes > 0 ? ` · ${fmtBytes(src.size_bytes)}` : ''}
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span>{src.license}</span>
                      {src.url && (
                        <a
                          href={src.url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-0.5 text-primary-ink hover:underline"
                        >
                          来源
                          <ExternalLink className="size-3" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <p className="m-0 text-[11px] leading-relaxed text-muted-foreground">
              数据源署名：地理归属使用{' '}
              <a
                href="https://github.com/lionsoul2014/ip2region"
                target="_blank"
                rel="noreferrer"
                className="text-primary-ink hover:underline"
              >
                ip2region
              </a>{' '}
              （Apache-2.0）；ASN 数据使用{' '}
              <a
                href="https://db-ip.com"
                target="_blank"
                rel="noreferrer"
                className="text-primary-ink hover:underline"
              >
                IP Geolocation by DB-IP
              </a>{' '}
              「IP to ASN Lite」（
              <a
                href="https://creativecommons.org/licenses/by/4.0/"
                target="_blank"
                rel="noreferrer"
                className="text-primary-ink hover:underline"
              >
                CC BY 4.0
              </a>
              ）。
            </p>
          </>
        )}
      </CardContent>
    </Card>
  )
}
