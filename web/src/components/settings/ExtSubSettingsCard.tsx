import { useEffect, useState, type FormEvent } from 'react'
import { Loader2, Save, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { useSettings, useUpdateSettings } from '@/api/settings'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'

const MIN_EXT_MAX_BYTES = 64 * 1024
const MAX_EXT_MAX_BYTES = 10 * 1024 * 1024

function formatMiBInput(bytes: number): string {
  const mib = bytes / (1024 * 1024)
  if (Number.isInteger(mib)) return String(mib)
  return String(Number(mib.toFixed(4)))
}

export function ExtSubSettingsCard() {
  const settingsQ = useSettings()
  const updateMut = useUpdateSettings()

  const [enabled, setEnabled] = useState(false)
  const [maxSources, setMaxSources] = useState(10)
  const [maxNodes, setMaxNodes] = useState(500)
  const [origMaxBytes, setOrigMaxBytes] = useState(2 * 1024 * 1024)
  const [maxMiBText, setMaxMiBText] = useState('2')
  const [maxBytesDirty, setMaxBytesDirty] = useState(false)
  const [fetchTimeoutSec, setFetchTimeoutSec] = useState(15)
  const [minRefreshMin, setMinRefreshMin] = useState(30)
  const [defaultRefreshMin, setDefaultRefreshMin] = useState(360)

  useEffect(() => {
    const d = settingsQ.data
    if (!d) return
    const bytes = d.portal_ext_sources_max_bytes ?? 2 * 1024 * 1024
    setEnabled(Boolean(d.portal_ext_sources_enabled))
    setMaxSources(d.portal_ext_sources_max_sources ?? 10)
    setMaxNodes(d.portal_ext_sources_max_nodes ?? 500)
    setOrigMaxBytes(bytes)
    setMaxMiBText(formatMiBInput(bytes))
    setMaxBytesDirty(false)
    setFetchTimeoutSec(d.portal_ext_sources_fetch_timeout_sec ?? 15)
    setMinRefreshMin(d.portal_ext_sources_min_refresh_min ?? 30)
    setDefaultRefreshMin(d.portal_ext_sources_default_refresh_min ?? 360)
  }, [settingsQ.data])

  const handleSave = async (e: FormEvent) => {
    e.preventDefault()
    const safeMinRefresh = Math.max(5, Math.min(1440, Math.floor(minRefreshMin) || 30))
    const safeDefaultRefresh = Math.max(
      safeMinRefresh,
      Math.min(10080, Math.floor(defaultRefreshMin) || 360),
    )
    // C22: 未改动单来源上限时原样保留后端精确字节值；改动时支持小数 MiB（64 KiB ~ 10 MiB）
    let nextMaxBytes = origMaxBytes
    if (maxBytesDirty) {
      const parsedMiB = Number(maxMiBText)
      if (!Number.isFinite(parsedMiB) || parsedMiB <= 0) {
        toast.error('单来源响应上限须为大于 0 的数字（支持小数，范围 0.0625 ~ 10 MiB）')
        return
      }
      nextMaxBytes = Math.max(
        MIN_EXT_MAX_BYTES,
        Math.min(MAX_EXT_MAX_BYTES, Math.round(parsedMiB * 1024 * 1024)),
      )
    }
    try {
      await updateMut.mutateAsync({
        portal_ext_sources_enabled: enabled,
        portal_ext_sources_max_sources: Math.max(1, Math.min(100, Math.floor(maxSources) || 10)),
        portal_ext_sources_max_nodes: Math.max(10, Math.min(5000, Math.floor(maxNodes) || 500)),
        portal_ext_sources_max_bytes: nextMaxBytes,
        portal_ext_sources_fetch_timeout_sec: Math.max(3, Math.min(60, Math.floor(fetchTimeoutSec) || 15)),
        portal_ext_sources_min_refresh_min: safeMinRefresh,
        portal_ext_sources_default_refresh_min: safeDefaultRefresh,
      })
      toast.success('外部订阅合并设置已保存')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存外部订阅设置失败')
    }
  }

  if (settingsQ.isLoading && !settingsQ.data) {
    return (
      <Card>
        <CardContent className="p-5">
          <Skeleton className="h-44 w-full" />
        </CardContent>
      </Card>
    )
  }

  return (
    <Card>
      <CardHeader className="flex-wrap gap-3">
        <div className="min-w-0">
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>门户外部订阅合并</span>
            <Badge variant={enabled ? 'success' : 'default'}>
              {enabled ? '已全局开启' : '默认关闭'}
            </Badge>
          </CardTitle>
          <CardDescription>
            允许用户在用户中心导入自己的第三方订阅链接或手动节点，并与 ZProxy 订阅合并输出
          </CardDescription>
        </div>
        <Switch
          checked={enabled}
          disabled={updateMut.isPending}
          onChange={setEnabled}
          ariaLabel="开启门户外部订阅合并"
        />
      </CardHeader>

      <CardContent>
        <form onSubmit={(e) => void handleSave(e)} className="flex flex-col gap-4">
          <div className="flex items-start gap-2 rounded-[8px] border border-border bg-muted/30 px-3.5 py-2.5 text-[12px] leading-relaxed text-muted-foreground">
            <ShieldCheck className="mt-0.5 size-4 shrink-0 text-primary" />
            <span>
              远程拉取默认启用 SSRF 防护（拒绝内网/回环/元数据/本机地址、限制重定向与解压体积），订阅请求本身仅读取缓存不触发实时拉取；可在用户详情页按单个用户覆写允许或禁止。
            </span>
          </div>

          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ext-max-sources">每用户最多来源数</Label>
              <Input
                id="ext-max-sources"
                type="number"
                min={1}
                max={100}
                value={maxSources}
                onChange={(e) => setMaxSources(Number(e.target.value))}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ext-max-nodes">合并后外部节点上限</Label>
              <Input
                id="ext-max-nodes"
                type="number"
                min={10}
                max={5000}
                value={maxNodes}
                onChange={(e) => setMaxNodes(Number(e.target.value))}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ext-max-mib">单来源响应上限（MiB）</Label>
              <Input
                id="ext-max-mib"
                type="number"
                step="any"
                min={0.0625}
                max={10}
                value={maxMiBText}
                onChange={(e) => {
                  setMaxMiBText(e.target.value)
                  setMaxBytesDirty(true)
                }}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ext-timeout-sec">拉取超时（秒）</Label>
              <Input
                id="ext-timeout-sec"
                type="number"
                min={3}
                max={60}
                value={fetchTimeoutSec}
                onChange={(e) => setFetchTimeoutSec(Number(e.target.value))}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ext-min-refresh">最小自动刷新间隔（分钟）</Label>
              <Input
                id="ext-min-refresh"
                type="number"
                min={5}
                max={1440}
                value={minRefreshMin}
                onChange={(e) => setMinRefreshMin(Number(e.target.value))}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ext-default-refresh">默认自动刷新间隔（分钟）</Label>
              <Input
                id="ext-default-refresh"
                type="number"
                min={5}
                max={10080}
                value={defaultRefreshMin}
                onChange={(e) => setDefaultRefreshMin(Number(e.target.value))}
              />
            </div>
          </div>

          <div className="flex justify-end">
            <Button variant="default" type="submit" size="sm" disabled={updateMut.isPending}>
              {updateMut.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <Save className="size-3.5" />}
              保存外部订阅设置
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}
