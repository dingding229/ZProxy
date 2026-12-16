import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Loader2, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import {
  formatRoutingError,
  useGeoData,
  useTriggerGeoDataUpdate,
  useUpdateGeoDataSettings,
} from '@/api/routing'
import { fmtBytes, fmtTime } from '@/lib/format'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'

export function GeoDataTab() {
  const geoQ = useGeoData()
  const updateSettings = useUpdateGeoDataSettings()
  const triggerUpdate = useTriggerGeoDataUpdate()

  const [geositeSource, setGeositeSource] = useState('v2fly')
  const [geoipSource, setGeoipSource] = useState('loyalsoldier')
  const [autoUpdate, setAutoUpdate] = useState(false)
  const [allowPrivateIp, setAllowPrivateIp] = useState(false)
  const [warpApiVersion, setWarpApiVersion] = useState('')

  const serverSnap = useMemo(() => {
    const s = geoQ.data?.settings
    if (!s) return null
    return {
      geositeSource: s.geosite_source,
      geoipSource: s.geoip_source,
      autoUpdate: s.auto_update,
      allowPrivateIp: Boolean(s.allow_private_ip),
      warpApiVersion: s.warp_api_version,
    }
  }, [geoQ.data?.settings])

  const isDirty = Boolean(
    serverSnap &&
      (geositeSource !== serverSnap.geositeSource ||
        geoipSource !== serverSnap.geoipSource ||
        autoUpdate !== serverSnap.autoUpdate ||
        allowPrivateIp !== serverSnap.allowPrivateIp ||
        warpApiVersion !== serverSnap.warpApiVersion),
  )

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  const syncFromServer = useCallback((s: NonNullable<typeof serverSnap>) => {
    setGeositeSource(s.geositeSource)
    setGeoipSource(s.geoipSource)
    setAutoUpdate(s.autoUpdate)
    setAllowPrivateIp(s.allowPrivateIp)
    setWarpApiVersion(s.warpApiVersion)
  }, [])

  useEffect(() => {
    if (!serverSnap) return
    if (!initializedRef.current || !dirtyRef.current) {
      initializedRef.current = true
      syncFromServer(serverSnap)
    }
  }, [serverSnap, syncFromServer])

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const cleanGeosite = geositeSource.trim()
      const cleanGeoip = geoipSource.trim()
      const cleanWarp = warpApiVersion.trim()
      await updateSettings.mutateAsync({
        geosite_source: cleanGeosite,
        geoip_source: cleanGeoip,
        auto_update: autoUpdate,
        allow_private_ip: allowPrivateIp,
        warp_api_version: cleanWarp,
      })
      setGeositeSource(cleanGeosite)
      setGeoipSource(cleanGeoip)
      setWarpApiVersion(cleanWarp)
      toast.success('已保存 GeoData 与 WARP 设置')
    } catch (err) {
      toast.error(formatRoutingError(err))
    }
  }

  const handleUpdateNow = async (kind?: 'geosite' | 'geoip') => {
    try {
      const res = await triggerUpdate.mutateAsync(kind ?? '')
      toast.success(`已更新 ${res.updated.map((u) => u.kind).join(' / ') || 'GeoData'} 数据文件`)
    } catch (err) {
      toast.error(formatRoutingError(err))
    }
  }

  if (geoQ.isLoading && !geoQ.data) {
    return (
      <Card>
        <CardContent className="flex flex-col gap-3">
          <Skeleton className="h-24 w-full" />
          <Skeleton className="h-36 w-full" />
        </CardContent>
      </Card>
    )
  }

  if (geoQ.isError) {
    return (
      <ErrorState
        title="加载 GeoData 状态失败"
        message={formatRoutingError(geoQ.error)}
        onRetry={() => void geoQ.refetch()}
      />
    )
  }

  const files = geoQ.data?.files ?? []
  const fileMap = new Map(files.map((f) => [f.kind, f]))

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle>GeoSite / GeoIP 数据文件</CardTitle>
              <Badge variant="teal" className="text-[11px]">
                服务器分流用
              </Badge>
            </div>
            <CardDescription>
              用于服务器路由分流规则（如 geoip:cn、geosite:netflix）；由主控统一下载并校验哈希，绑定路由方案的服务器按需增量拉取。
            </CardDescription>
          </div>
          <Button
            variant="default"
            size="sm"
            disabled={triggerUpdate.isPending}
            onClick={() => void handleUpdateNow()}
          >
            {triggerUpdate.isPending ? <Loader2 className="animate-spin" /> : <RefreshCw />}
            立即更新全部
          </Button>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {(['geosite', 'geoip'] as const).map((kind) => {
            const rec = fileMap.get(kind)
            return (
              <div
                key={kind}
                className="flex flex-col gap-2 rounded-[8px] border border-border bg-muted/30 p-3.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="tabular-mono text-[14px] font-semibold uppercase">{kind}.dat</span>
                  <div className="flex items-center gap-2">
                    {rec ? (
                      <Badge variant="success">已就绪</Badge>
                    ) : (
                      <Badge variant="default">未下载</Badge>
                    )}
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={triggerUpdate.isPending}
                      onClick={() => void handleUpdateNow(kind)}
                    >
                      更新
                    </Button>
                  </div>
                </div>
                {rec ? (
                  <div className="tabular-mono flex flex-col gap-1 text-[12px] text-muted-foreground">
                    <div>大小：{fmtBytes(rec.size)} · 更新于 {fmtTime(rec.fetched_at, 'full')}</div>
                    <div className="truncate" title={rec.sha256}>
                      SHA256：{rec.sha256.slice(0, 20)}…
                    </div>
                  </div>
                ) : (
                  <div className="text-[12px] text-muted-foreground">
                    尚未拉取 {kind}.dat，点击「更新」将从下方配置的数据源下载。
                  </div>
                )}
              </div>
            )
          })}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle className="flex flex-wrap items-center gap-2">
              <span>数据源与 WARP 接口设置</span>
              {isDirty && <Badge variant="warning">有未保存修改</Badge>}
            </CardTitle>
            <CardDescription>
              支持内置预设 <span className="tabular-mono">v2fly</span> /{' '}
              <span className="tabular-mono">loyalsoldier</span> 或自定义 HTTP(S) 下载地址
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleSave(e)} className="flex flex-col gap-4">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="geo-site-src">GeoSite 数据源</Label>
                <Input
                  id="geo-site-src"
                  className="tabular-mono"
                  value={geositeSource}
                  onChange={(e) => setGeositeSource(e.target.value)}
                  placeholder="v2fly / loyalsoldier / https://..."
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="geo-ip-src">GeoIP 数据源</Label>
                <Input
                  id="geo-ip-src"
                  className="tabular-mono"
                  value={geoipSource}
                  onChange={(e) => setGeoipSource(e.target.value)}
                  placeholder="loyalsoldier / v2fly / https://..."
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="warp-api-ver">Cloudflare WARP 注册 API 版本</Label>
                <Input
                  id="warp-api-ver"
                  className="tabular-mono"
                  value={warpApiVersion}
                  onChange={(e) => setWarpApiVersion(e.target.value)}
                  placeholder="v0a2158"
                />
              </div>
              <div className="flex flex-col justify-end gap-2 pb-1">
                <label className="inline-flex items-center gap-2 text-[13px] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoUpdate}
                    onChange={(e) => setAutoUpdate(e.target.checked)}
                    className="size-4 accent-primary"
                  />
                  <span>启用每周自动更新 GeoData</span>
                </label>
                <label className="inline-flex items-center gap-2 text-[13px] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={allowPrivateIp}
                    onChange={(e) => setAllowPrivateIp(e.target.checked)}
                    className="size-4 accent-primary"
                  />
                  <span>允许内网镜像地址（默认关闭；云元数据与链路本地仍拒绝）</span>
                </label>
              </div>
            </div>

            <div className="flex justify-end gap-2">
              {isDirty && serverSnap && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={updateSettings.isPending}
                  onClick={() => syncFromServer(serverSnap)}
                >
                  撤销
                </Button>
              )}
              <Button
                variant="default"
                type="submit"
                size="sm"
                disabled={!isDirty || updateSettings.isPending}
              >
                {updateSettings.isPending ? '保存中…' : '保存'}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  )
}
