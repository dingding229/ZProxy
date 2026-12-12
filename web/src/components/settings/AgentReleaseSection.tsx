import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, CloudDownload, Loader2, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import { useCheckAgentReleases } from '@/api/nodes'
import { useSettings, useUpdateSettings } from '@/api/settings'
import { useCheckSystemUpdate, useSystemUpdate } from '@/api/systemUpdate'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'

const GITHUB_RELEASE_SOURCE_DISPLAY = 'github.com/dingding229/ZProxy/releases'

export function AgentReleaseSection() {
  const settingsQ = useSettings()
  const updateSettings = useUpdateSettings()
  const checkReleases = useCheckAgentReleases()
  const sysUpdateQ = useSystemUpdate()
  const checkSysUpdate = useCheckSystemUpdate()

  const [proxy, setProxy] = useState('')
  const [masterUpdateEnabled, setMasterUpdateEnabled] = useState(true)
  const [errMsg, setErrMsg] = useState('')

  const serverSnap = useMemo(() => {
    const data = settingsQ.data
    if (!data) return null
    return {
      proxy: data.agent_release_proxy ?? '',
      masterUpdateEnabled: data.master_update_check_enabled ?? true,
    }
  }, [settingsQ.data])

  const isDirty = Boolean(
    serverSnap &&
      (proxy !== serverSnap.proxy || masterUpdateEnabled !== serverSnap.masterUpdateEnabled),
  )

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  const syncFromServer = useCallback((snap: NonNullable<typeof serverSnap>) => {
    setProxy(snap.proxy)
    setMasterUpdateEnabled(snap.masterUpdateEnabled)
    setErrMsg('')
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
    setErrMsg('')
    try {
      const cleanProxy = proxy.trim()
      await updateSettings.mutateAsync({
        agent_release_proxy: cleanProxy,
        master_update_check_enabled: masterUpdateEnabled,
      })
      setProxy(cleanProxy)
      toast.success('已保存更新与代理设置')
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '保存设置失败'
      setErrMsg(msg)
      toast.error(msg)
    }
  }

  const handleCheckMaster = async () => {
    try {
      const res = await checkSysUpdate.mutateAsync()
      if (res.has_update) {
        toast.success(`发现主控新版本 v${res.latest_version}`)
      } else {
        toast.success('主控当前已是最新版本')
      }
    } catch (err) {
      if (err instanceof ApiError && (err.code === 'rate_limited' || err.status === 429)) {
        toast.warning('检查过于频繁，请稍后再试')
      } else {
        toast.error(err instanceof Error ? err.message : '检查主控更新失败')
      }
    }
  }

  const handleCheck = async () => {
    try {
      const res = await checkReleases.mutateAsync()
      const dlCnt = res.downloaded?.length ?? 0
      const rejCnt = res.rejected?.length ?? 0
      toast.success(
        `检查完成：共 ${res.checked} 个版本，新下载 ${dlCnt} 个${rejCnt > 0 ? `，拒绝 ${rejCnt} 个` : ''}`,
      )
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '检查 Agent 发布源失败')
    }
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>Agent 发布源</span>
            {isDirty && <Badge variant="warning">有未保存修改</Badge>}
          </CardTitle>
          <CardDescription>
            主控定期（每 6 小时）与手动从官方 GitHub Releases 拉取并验签 Agent 发布包，可按需配置下载代理
          </CardDescription>
        </div>
        <Button
          variant="outline"
          size="xs"
          disabled={checkReleases.isPending}
          onClick={() => void handleCheck()}
        >
          {checkReleases.isPending ? <Loader2 className="animate-spin" /> : <CloudDownload className="size-3.5" />}
          立即检查更新
        </Button>
      </CardHeader>

      <CardContent>
        <form onSubmit={(e) => void handleSave(e)} className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <Label>发布源</Label>
            <div className="tabular-mono rounded-[8px] border border-border bg-muted/40 px-3 py-2 text-[13px] text-foreground">
              {GITHUB_RELEASE_SOURCE_DISPLAY}
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="agent-rel-proxy">下载代理（可选）</Label>
            <Input
              id="agent-rel-proxy"
              className="tabular-mono"
              value={proxy}
              onChange={(e) => setProxy(e.target.value)}
              placeholder="留空直连；支持 http:// / https:// / socks5:// / socks5h://"
            />
          </div>

          <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/30 px-3.5 py-2.5">
            <div className="min-w-0">
              <div className="text-[13px] font-semibold text-foreground">检查主控新版本</div>
              <div className="text-[12px] text-muted-foreground">
                每 6 小时从 GitHub Releases 检查 <code className="tabular-mono">master-v*</code> 新版本（复用上方代理）
                {sysUpdateQ.data?.has_update && (
                  <span className="ml-1.5 font-medium text-info">
                    · 发现 v{sysUpdateQ.data.latest_version}
                  </span>
                )}
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={checkSysUpdate.isPending}
                onClick={() => void handleCheckMaster()}
              >
                {checkSysUpdate.isPending ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="size-3.5" />
                )}
                检查主控
              </Button>
              <Switch
                id="s-master-update-check"
                checked={masterUpdateEnabled}
                onChange={setMasterUpdateEnabled}
                ariaLabel="检查主控新版本"
              />
            </div>
          </div>

          {errMsg && (
            <div className="flex items-start gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>{errMsg}</span>
            </div>
          )}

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
  )
}
