import { useEffect, useState, type FormEvent } from 'react'
import { Ban, Plus, Shield, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  useAddSubIPBan,
  useDeleteSubIPBan,
  useSubIPBans,
  useSubSecuritySettings,
  useUpdateSubSecuritySettings,
  type SubIPBan,
} from '@/api/subSecurity'
import { ApiError } from '@/api/http'
import { fmtTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog } from '@/components/ui/dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { IpWithGeo } from '@/components/IpWithGeo'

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
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={cn(
          'relative inline-flex h-[22px] w-[38px] shrink-0 cursor-pointer items-center rounded-full transition-colors',
          checked ? 'bg-primary' : 'bg-border-strong',
        )}
      >
        <span
          className={cn(
            'inline-block size-4 rounded-full bg-white shadow transition-transform',
            checked ? 'translate-x-[19px]' : 'translate-x-[3px]',
          )}
        />
      </button>
    </div>
  )
}

export function SubSecuritySection() {
  const settingsQ = useSubSecuritySettings()
  const bansQ = useSubIPBans()
  const updateMut = useUpdateSubSecuritySettings()
  const addBanMut = useAddSubIPBan()
  const delBanMut = useDeleteSubIPBan()

  const [disableLongLink, setDisableLongLink] = useState(false)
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

  const [banDialogOpen, setBanDialogOpen] = useState(false)
  const [banIp, setBanIp] = useState('')
  const [banDuration, setBanDuration] = useState('60')
  const [banReason, setBanReason] = useState('')
  const [unbanTarget, setUnbanTarget] = useState<SubIPBan | null>(null)

  useEffect(() => {
    if (!settingsQ.data) return
    const s = settingsQ.data
    setDisableLongLink(s.disable_long_link)
    setOnlyProxyClients(s.only_proxy_clients)
    setSkipPrivateIp(s.skip_private_ip)
    setBfEnabled(s.brute_force_enabled)
    setBfMaxAttempts(String(s.brute_force_max_attempts))
    setBfWindowSec(String(s.brute_force_window_sec))
    setBfBanMin(String(s.brute_force_ban_min))
    setRlEnabled(s.rate_limit_enabled)
    setRlMax(String(s.rate_limit_max))
    setRlWindowSec(String(s.rate_limit_window_sec))
  }, [settingsQ.data])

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
        disable_long_link: disableLongLink,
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
      toast.success('订阅安全设置已保存并即时生效')
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '保存订阅安全设置失败'
      setSettingsErr(msg)
      toast.error(msg)
    }
  }

  const handleAddBan = async (e: FormEvent) => {
    e.preventDefault()
    const cleanIp = banIp.trim()
    if (!cleanIp) {
      toast.error('请输入要封禁的 IP 地址')
      return
    }
    const dur = Number(banDuration || 0)
    if (!Number.isInteger(dur) || dur < 0 || dur > 525600) {
      toast.error('封禁时长须为 0（永久）或 1–525600 分钟')
      return
    }
    try {
      await addBanMut.mutateAsync({
        ip: cleanIp,
        duration_min: dur,
        reason: banReason.trim(),
      })
      toast.success(`已封禁 IP ${cleanIp}`)
      setBanDialogOpen(false)
      setBanIp('')
      setBanDuration('60')
      setBanReason('')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '添加封禁失败')
    }
  }

  const handleUnban = async () => {
    if (!unbanTarget) return
    try {
      await delBanMut.mutateAsync(unbanTarget.id)
      toast.success(`已解封 IP ${unbanTarget.ip}`)
      setUnbanTarget(null)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '解封失败')
    }
  }

  const bans = bansQ.data ?? []

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex items-center gap-2">
            <Shield className="size-4 text-primary" />
            订阅安全防护
          </CardTitle>
          <CardDescription>
            控制短链与长链接开关、暴力探测封禁、IP 频率限制与封禁列表（修改即时生效）
          </CardDescription>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            setBanIp('')
            setBanDuration('60')
            setBanReason('')
            setBanDialogOpen(true)
          }}
        >
          <Plus />
          手动封禁 IP
        </Button>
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
                title="关闭长链接（仅允许 /s/短码 访问）"
                description="开启后访问 /sub/{token} 将返回 404，请先为用户生成短码"
                checked={disableLongLink}
                onChange={setDisableLongLink}
              />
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
                  description="同 IP 短时间多次访问无效令牌/短码时自动封禁（返回 404 不暴露）"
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

            <div className="flex justify-end">
              <Button type="submit" size="sm" disabled={updateMut.isPending}>
                {updateMut.isPending ? '保存中...' : '保存订阅安全设置'}
              </Button>
            </div>
          </form>
        )}

        {/* Active IP Bans List */}
        <div className="flex flex-col gap-2.5 border-t border-border pt-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-foreground">
              <Ban className="size-4 text-destructive" />
              <span>当前生效的 IP 封禁列表（{bans.length}）</span>
            </div>
          </div>

          {bansQ.isLoading ? (
            <Skeleton className="h-20 w-full" />
          ) : bansQ.isError ? (
            <ErrorState
              title="加载封禁列表失败"
              message={bansQ.error instanceof Error ? bansQ.error.message : '请稍后重试'}
              onRetry={() => void bansQ.refetch()}
            />
          ) : bans.length === 0 ? (
            <div className="rounded-[8px] border border-dashed border-border bg-muted/30 py-6 text-center text-[12px] text-muted-foreground">
              当前没有被封禁的 IP
            </div>
          ) : (
            <div className="overflow-hidden rounded-[8px] border border-border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>IP</TableHead>
                    <TableHead>来源</TableHead>
                    <TableHead>原因</TableHead>
                    <TableHead>封禁时间</TableHead>
                    <TableHead>到期时间</TableHead>
                    <TableHead className="text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {bans.map((b) => (
                    <TableRow key={b.id}>
                      <TableCell className="whitespace-nowrap">
                        <IpWithGeo ip={b.ip} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <Badge variant={b.source === 'auto' ? 'warning' : 'default'}>
                          {b.source === 'auto' ? `自动（${b.attempts}次）` : '手动'}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-[220px] truncate text-[12px] text-muted-foreground">
                        {b.reason || '—'}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                        {b.banned_at > 0 ? fmtTime(b.banned_at, 'full') : '—'}
                      </TableCell>
                      <TableCell className="tabular-mono whitespace-nowrap text-[12px]">
                        {b.expires_at > 0 ? fmtTime(b.expires_at, 'full') : '永久'}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-right">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => setUnbanTarget(b)}
                        >
                          <Trash2 className="size-3" />
                          解封
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </div>
      </CardContent>

      {/* Add Manual Ban Dialog */}
      <Dialog
        open={banDialogOpen}
        onOpenChange={setBanDialogOpen}
        title="手动封禁 IP"
        footer={
          <>
            <Button variant="outline" onClick={() => setBanDialogOpen(false)} disabled={addBanMut.isPending}>
              取消
            </Button>
            <Button type="submit" form="add-sub-ban-form" variant="destructive" disabled={addBanMut.isPending}>
              {addBanMut.isPending ? '封禁中...' : '确认封禁'}
            </Button>
          </>
        }
      >
        <form id="add-sub-ban-form" onSubmit={(e) => void handleAddBan(e)} className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ban-ip">IP 地址（IPv4 或 IPv6）</Label>
            <Input
              id="ban-ip"
              className="tabular-mono"
              value={banIp}
              onChange={(e) => setBanIp(e.target.value)}
              placeholder="例如：203.0.113.77"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ban-duration">封禁时长（分钟，0 = 永久）</Label>
            <Input
              id="ban-duration"
              type="number"
              min={0}
              max={525600}
              className="tabular-mono"
              value={banDuration}
              onChange={(e) => setBanDuration(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="ban-reason">封禁原因（可选）</Label>
            <Input
              id="ban-reason"
              value={banReason}
              onChange={(e) => setBanReason(e.target.value)}
              placeholder="例如：异常扫描订阅链接"
            />
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(unbanTarget)}
        onOpenChange={(v) => {
          if (!v) setUnbanTarget(null)
        }}
        title="确认解封 IP？"
        description={unbanTarget ? `解封后 ${unbanTarget.ip} 将立即恢复访问订阅接口。` : ''}
        confirmLabel="确认解封"
        loading={delBanMut.isPending}
        onConfirm={() => void handleUnban()}
      />
    </Card>
  )
}
