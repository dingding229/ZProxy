import { useEffect, useState } from 'react'
import { AlertTriangle, CloudDownload, Loader2, Save } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/api/http'
import { useCheckAgentReleases } from '@/api/nodes'
import { useSettings, useUpdateSettings } from '@/api/settings'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

const GITHUB_RELEASE_SOURCE_DISPLAY = 'github.com/dingding229/ZProxy/releases'

export function AgentReleaseSection() {
  const settingsQ = useSettings()
  const updateSettings = useUpdateSettings()
  const checkReleases = useCheckAgentReleases()

  const [proxy, setProxy] = useState('')
  const [errMsg, setErrMsg] = useState('')

  useEffect(() => {
    const data = settingsQ.data
    if (!data) return
    setProxy(data.agent_release_proxy ?? '')
  }, [settingsQ.data])

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrMsg('')
    try {
      await updateSettings.mutateAsync({
        agent_release_proxy: proxy.trim(),
      })
      toast.success('已保存下载代理设置')
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '保存下载代理设置失败'
      setErrMsg(msg)
      toast.error(msg)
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
          <CardTitle className="flex items-center gap-2">
            <CloudDownload className="size-4" />
            <span>Agent 发布源</span>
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

          {errMsg && (
            <div className="flex items-start gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>{errMsg}</span>
            </div>
          )}

          <div>
            <Button variant="default" type="submit" disabled={updateSettings.isPending}>
              {updateSettings.isPending ? <Loader2 className="animate-spin" /> : <Save />}
              保存代理设置
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}
