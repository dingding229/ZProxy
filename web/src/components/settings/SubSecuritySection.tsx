import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { Link } from '@tanstack/react-router'
import { ArrowRight, Ban } from 'lucide-react'
import { toast } from 'sonner'
import {
  useSubIPBans,
  useSubSecuritySettings,
  useUpdateSubSecuritySettings,
} from '@/api/subSecurity'
import { ApiError } from '@/api/http'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'

function SwitchToggle({
  title,
  description,
  checked,
  onChange,
}: {
  title: string
  description: string
  checked: boolean
  onChange: (next: boolean) => void
}) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/40 px-3 py-2.5">
      <div className="min-w-0">
        <div className="text-[13px] font-semibold text-foreground">{title}</div>
        <div className="text-[12px] text-muted-foreground">{description}</div>
      </div>
      <Switch checked={checked} onChange={onChange} ariaLabel={title} />
    </div>
  )
}

export function SubSecuritySection() {
  const settingsQ = useSubSecuritySettings()
  const bansQ = useSubIPBans()
  const updateMut = useUpdateSubSecuritySettings()

  const [onlyProxyClients, setOnlyProxyClients] = useState(false)
  const [skipPrivateIp, setSkipPrivateIp] = useState(true)
  const [bfEnabled, setBfEnabled] = useState(true)
  const [bfMaxAttempts, setBfMaxAttempts] = useState('10')
  const [bfWindowSec, setBfWindowSec] = useState('600')
  const [bfBanMin, setBfBanMin] = useState('60')
  const [rlEnabled, setRlEnabled] = useState(true)
  const [rlMax, setRlMax] = useState('60')
  const [rlWindowSec, setRlWindowSec] = useState('600')
  const [settingsErr, setSettingsErr] = useState('')

  const serverSnapshot = useMemo(() => {
    const s = settingsQ.data
    if (!s) return null
    return {
      onlyProxyClients: s.only_proxy_clients,
      skipPrivateIp: s.skip_private_ip,
      bfEnabled: s.brute_force_enabled,
      bfMaxAttempts: String(s.brute_force_max_attempts),
      bfWindowSec: String(s.brute_force_window_sec),
      bfBanMin: String(s.brute_force_ban_min),
      rlEnabled: s.rate_limit_enabled,
      rlMax: String(s.rate_limit_max),
      rlWindowSec: String(s.rate_limit_window_sec),
    }
  }, [settingsQ.data])

  const isDirty = useMemo(() => {
    if (!serverSnapshot) return false
    return (
      onlyProxyClients !== serverSnapshot.onlyProxyClients ||
      skipPrivateIp !== serverSnapshot.skipPrivateIp ||
      bfEnabled !== serverSnapshot.bfEnabled ||
      bfMaxAttempts !== serverSnapshot.bfMaxAttempts ||
      bfWindowSec !== serverSnapshot.bfWindowSec ||
      bfBanMin !== serverSnapshot.bfBanMin ||
      rlEnabled !== serverSnapshot.rlEnabled ||
      rlMax !== serverSnapshot.rlMax ||
      rlWindowSec !== serverSnapshot.rlWindowSec
    )
  }, [
    serverSnapshot,
    onlyProxyClients,
    skipPrivateIp,
    bfEnabled,
    bfMaxAttempts,
    bfWindowSec,
    bfBanMin,
    rlEnabled,
    rlMax,
    rlWindowSec,
  ])

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  const syncFromServer = useCallback((s: NonNullable<typeof serverSnapshot>) => {
    setOnlyProxyClients(s.onlyProxyClients)
    setSkipPrivateIp(s.skipPrivateIp)
    setBfEnabled(s.bfEnabled)
    setBfMaxAttempts(s.bfMaxAttempts)
    setBfWindowSec(s.bfWindowSec)
    setBfBanMin(s.bfBanMin)
    setRlEnabled(s.rlEnabled)
    setRlMax(s.rlMax)
    setRlWindowSec(s.rlWindowSec)
    setSettingsErr('')
  }, [])

  useEffect(() => {
    if (!serverSnapshot) return
    if (!initializedRef.current || !dirtyRef.current) {
      initializedRef.current = true
      syncFromServer(serverSnapshot)
    }
  }, [serverSnapshot, syncFromServer])

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault()
    const maxAttempts = Number(bfMaxAttempts)
    const bfWin = Number(bfWindowSec)
    const banMin = Number(bfBanMin)
    const rMax = Number(rlMax)
    const rWin = Number(rlWindowSec)
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 1000) {
      setSettingsErr('暴力防护失败次数须为 1–1000 的整数')
      return
    }
    if (!Number.isInteger(bfWin) || bfWin < 10 || bfWin > 86400) {
      setSettingsErr('暴力防护统计窗口须为 10–86400 秒')
      return
    }
    if (!Number.isInteger(banMin) || banMin < 1 || banMin > 525600) {
      setSettingsErr('自动封禁时长须为 1–525600 分钟')
      return
    }
    if (!Number.isInteger(rMax) || rMax < 1 || rMax > 10000) {
      setSettingsErr('限频最大次数须为 1–10000 的整数')
      return
    }
    if (!Number.isInteger(rWin) || rWin < 10 || rWin > 86400) {
      setSettingsErr('限频统计窗口须为 10–86400 秒')
      return
    }
    setSettingsErr('')
    try {
      await updateMut.mutateAsync({
        only_proxy_clients: onlyProxyClients,
        skip_private_ip: skipPrivateIp,
        brute_force_enabled: bfEnabled,
        brute_force_max_attempts: maxAttempts,
        brute_force_window_sec: bfWin,
        brute_force_ban_min: banMin,
        rate_limit_enabled: rlEnabled,
        rate_limit_max: rMax,
        rate_limit_window_sec: rWin,
      })
      setBfMaxAttempts(String(maxAttempts))
      setBfWindowSec(String(bfWin))
      setBfBanMin(String(banMin))
      setRlMax(String(rMax))
      setRlWindowSec(String(rWin))
      toast.success('订阅安全设置已保存并即时生效')
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '保存订阅安全设置失败'
      setSettingsErr(msg)
      toast.error(msg)
    }
  }

  const banCount = bansQ.data?.length ?? 0

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>订阅安全防护</span>
            {isDirty && <Badge variant="warning">有未保存修改</Badge>}
          </CardTitle>
          <CardDescription>
            控制客户端限制、暴力探测封禁与 IP 频率限制（修改即时生效）
          </CardDescription>
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-5">
        {settingsQ.isLoading ? (
          <Skeleton className="h-44 w-full" />
        ) : settingsQ.isError ? (
          <ErrorState
            title="加载订阅安全设置失败"
            message={settingsQ.error instanceof Error ? settingsQ.error.message : '请稍后重试'}
            onRetry={() => void settingsQ.refetch()}
          />
        ) : (
          <form onSubmit={(e) => void handleSaveSettings(e)} className="flex flex-col gap-4">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <SwitchToggle
                title="仅限代理客户端拉取"
                description="非已知代理客户端（如浏览器、聊天预览、空 UA）返回 403"
                checked={onlyProxyClients}
                onChange={setOnlyProxyClients}
              />
              <SwitchToggle
                title="不封禁内网 IP"
                description="回环与私有网段自动跳过暴力封禁与频率限制"
                checked={skipPrivateIp}
                onChange={setSkipPrivateIp}
              />
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* Brute Force */}
              <div className="flex flex-col gap-3 rounded-[10px] border border-border bg-muted/30 p-3.5">
                <SwitchToggle
                  title="暴力探测防护"
                  description="同 IP 短时间多次访问无效订阅令牌时自动封禁（返回 404 不暴露）"
                  checked={bfEnabled}
                  onChange={setBfEnabled}
                />
                <div className="grid grid-cols-3 gap-2.5">
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="sec-bf-max">失败次数</Label>
                    <Input
                      id="sec-bf-max"
                      type="number"
                      min={1}
                      max={1000}
                      disabled={!bfEnabled}
                      className="tabular-mono"
                      value={bfMaxAttempts}
                      onChange={(e) => setBfMaxAttempts(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="sec-bf-win">窗口（秒）</Label>
                    <Input
                      id="sec-bf-win"
                      type="number"
                      min={10}
                      max={86400}
                      disabled={!bfEnabled}
                      className="tabular-mono"
                      value={bfWindowSec}
                      onChange={(e) => setBfWindowSec(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="sec-bf-ban">封禁（分钟）</Label>
                    <Input
                      id="sec-bf-ban"
                      type="number"
                      min={1}
                      max={525600}
                      disabled={!bfEnabled}
                      className="tabular-mono"
                      value={bfBanMin}
                      onChange={(e) => setBfBanMin(e.target.value)}
                    />
                  </div>
                </div>
              </div>

              {/* Rate Limit */}
              <div className="flex flex-col gap-3 rounded-[10px] border border-border bg-muted/30 p-3.5">
                <SwitchToggle
                  title="IP 订阅频率限制"
                  description="同 IP 在时间窗口内超过最大订阅请求数时返回 429"
                  checked={rlEnabled}
                  onChange={setRlEnabled}
                />
                <div className="grid grid-cols-2 gap-2.5">
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="sec-rl-max">窗口内最大次数</Label>
                    <Input
                      id="sec-rl-max"
                      type="number"
                      min={1}
                      max={10000}
                      disabled={!rlEnabled}
                      className="tabular-mono"
                      value={rlMax}
                      onChange={(e) => setRlMax(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="sec-rl-win">统计窗口（秒）</Label>
                    <Input
                      id="sec-rl-win"
                      type="number"
                      min={10}
                      max={86400}
                      disabled={!rlEnabled}
                      className="tabular-mono"
                      value={rlWindowSec}
                      onChange={(e) => setRlWindowSec(e.target.value)}
                    />
                  </div>
                </div>
              </div>
            </div>

            {settingsErr && <p className="m-0 text-[12px] text-destructive">{settingsErr}</p>}

            <div className="flex justify-end gap-2">
              {isDirty && serverSnapshot && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={updateMut.isPending}
                  onClick={() => syncFromServer(serverSnapshot)}
                >
                  撤销
                </Button>
              )}
              <Button
                variant="default"
                type="submit"
                size="sm"
                disabled={!isDirty || updateMut.isPending}
              >
                {updateMut.isPending ? '保存中…' : '保存'}
              </Button>
            </div>
          </form>
        )}

        {/* 订阅封禁列表已迁移至「访问控制 → IP 屏蔽 → 订阅封禁」 */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-4 text-[13px]">
          <div className="flex items-center gap-2 text-muted-foreground">
            <Ban className="size-4 text-destructive" />
            <span>
              当前生效订阅封禁：<strong className="tabular-mono text-foreground">{banCount}</strong> 条（已合并至「IP 屏蔽 → 订阅封禁」统一管理）
            </span>
          </div>
          <Link
            to="/access-rules"
            search={{ tab: 'ip-blocks', sub: 'sub-bans' }}
            className="inline-flex items-center gap-1 font-medium text-primary hover:underline"
          >
            查看封禁列表
            <ArrowRight className="size-3.5" />
          </Link>
        </div>
      </CardContent>
    </Card>
  )
}
