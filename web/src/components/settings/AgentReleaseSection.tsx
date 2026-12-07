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
import { SegmentedControl } from '@/components/ui/tabs'

const DEFAULT_GITHUB_SOURCE = 'https://github.com/dingding229/ZProxy/releases'

type ReleaseSourceMode = 'default' | 'custom' | 'off'

function inferMode(raw?: string): ReleaseSourceMode {
  const s = (raw ?? '').trim()
  if (s === 'off') return 'off'
  if (!s || s === DEFAULT_GITHUB_SOURCE) return 'default'
  return 'custom'
}

export function AgentReleaseSection() {
  const settingsQ = useSettings()
  const updateSettings = useUpdateSettings()
  const checkReleases = useCheckAgentReleases()

  const [mode, setMode] = useState<ReleaseSourceMode>('default')
  const [customUrl, setCustomUrl] = useState('')
  const [proxy, setProxy] = useState('')
  const [errMsg, setErrMsg] = useState('')

  useEffect(() => {
    const data = settingsQ.data
    if (!data) return
    const m = inferMode(data.agent_release_source)
    setMode(m)
    if (m === 'custom') {
      setCustomUrl(data.agent_release_source ?? '')
    }
    setProxy(data.agent_release_proxy ?? '')
  }, [settingsQ.data])

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrMsg('')
    let nextSource = ''
    if (mode === 'off') {
      nextSource = 'off'
    } else if (mode === 'custom') {
      const trimmed = customUrl.trim()
      if (!trimmed) {
        setErrMsg('请填写自定义发布源 URL（http:// 或 https://）')
        return
      }
      nextSource = trimmed
    }

    try {
      await updateSettings.mutateAsync({
        agent_release_source: nextSource,
        agent_release_proxy: proxy.trim(),
      })
      toast.success('已保存 Agent 发布源设置')
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '保存 Agent 发布源设置失败'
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
            配置主控定期（每 6 小时）与手动拉取 Agent 发布包的来源与可选代理，主控与 Agent 版本独立演进
          </CardDescription>
        </div>
        <Button
          variant="outline"
          size="xs"
          disabled={mode === 'off' || checkReleases.isPending}
          onClick={() => void handleCheck()}
        >
          {checkReleases.isPending ? <Loader2 className="animate-spin" /> : <CloudDownload className="size-3.5" />}
          立即检查更新
        </Button>
      </CardHeader>

      <CardContent>
        <form onSubmit={(e) => void handleSave(e)} className="flex flex-col gap-4">
          <div className="flex flex-col gap-2">
            <Label>发布源模式</Label>
            <div>
              <SegmentedControl<ReleaseSourceMode>
                value={mode}
                onChange={(m) => {
                  setMode(m)
                  setErrMsg('')
                }}
                items={[
                  { value: 'default', label: '默认 GitHub' },
                  { value: 'custom', label: '自定义 URL' },
                  { value: 'off', label: '关闭' },
                ]}
              />
            </div>
            {mode === 'default' && (
              <p className="tabular-mono m-0 text-[12px] text-muted-foreground">
                默认源：{DEFAULT_GITHUB_SOURCE}
              </p>
            )}
            {mode === 'off' && (
              <p className="m-0 text-[12px] text-muted-foreground">
                关闭后主控不再主动连接外部发布源，仅使用镜像内置或此前已下载的 Agent 版本。
              </p>
            )}
          </div>

          {mode === 'custom' && (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="agent-rel-url">自定义发布源 URL</Label>
              <Input
                id="agent-rel-url"
                className="tabular-mono"
                value={customUrl}
                onChange={(e) => setCustomUrl(e.target.value)}
                placeholder="https://releases.example.com/zproxy/index.json"
              />
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="agent-rel-proxy">拉取代理（可选）</Label>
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
              保存发布源设置
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}
