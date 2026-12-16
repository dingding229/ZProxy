import { useState } from 'react'
import { Ban, RefreshCw, ShieldAlert, ShieldBan } from 'lucide-react'
import { toast } from 'sonner'
import { useKickUserOnlineIP, useUserOnlineIPs } from '@/api/accessRules'
import { useUpdateUser } from '@/api/users'
import type { UserDetail } from '@/api/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select } from '@/components/ui/select'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { fmtTime } from '@/lib/format'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { IPBlockAddDialog } from '@/components/ipblocks/IPBlockAddDialog'

interface Props {
  user: UserDetail
}

export function UserOnlineIPsCard({ user }: Props) {
  const onlineQ = useUserOnlineIPs(user.id)
  const kickM = useKickUserOnlineIP(user.id)
  const updateUserM = useUpdateUser(user.id)

  const [editingLimit, setEditingLimit] = useState(false)
  const [blockSourceIP, setBlockSourceIP] = useState<string | null>(null)
  const [maxIPsInput, setMaxIPsInput] = useState(
    user.max_online_ips !== null && user.max_online_ips !== undefined
      ? String(user.max_online_ips)
      : '',
  )
  const [actionInput, setActionInput] = useState<string>(user.online_ip_action || '__inherit__')

  const initialMaxIPs =
    user.max_online_ips !== null && user.max_online_ips !== undefined
      ? String(user.max_online_ips)
      : ''
  const initialAction = user.online_ip_action || '__inherit__'
  const limitDirty = editingLimit && (maxIPsInput !== initialMaxIPs || actionInput !== initialAction)
  useUnsavedGuard(limitDirty)

  const data = onlineQ.data
  const ips = data?.ips ?? []
  const effMax = data?.effective_max_online_ips ?? 0
  const effAction = data?.effective_online_ip_action ?? 'alert'
  const winMin = Math.round((data?.online_window_sec ?? 300) / 60)
  const nowSec = Math.floor(Date.now() / 1000)

  const handleSaveLimit = async () => {
    const trimmed = maxIPsInput.trim()
    const payload: {
      max_online_ips?: number
      clear_max_online_ips?: boolean
      online_ip_action?: '' | 'alert' | 'reject'
    } = {
      online_ip_action: (actionInput === '__inherit__' ? '' : actionInput) as
        | ''
        | 'alert'
        | 'reject',
    }
    if (trimmed === '') {
      payload.clear_max_online_ips = true
    } else {
      const n = Number(trimmed)
      if (!Number.isInteger(n) || n < 0 || n > 1000) {
        toast.error('在线 IP 上限须为 0–1000 的整数（留空表示继承套餐）')
        return
      }
      payload.max_online_ips = n
    }
    try {
      await updateUserM.mutateAsync(payload)
      toast.success('在线 IP 限制已更新')
      setEditingLimit(false)
      void onlineQ.refetch()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    }
  }

  const handleKick = async (ip: string) => {
    try {
      await kickM.mutateAsync({ ip, duration_sec: 600 })
      toast.success(`已踢出 ${ip} 并临时拒绝 10 分钟`)
    } catch (e) {
      toast.error(e instanceof Error ? e.message : '操作失败')
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <span>在线 IP / 设备数限制</span>
            {limitDirty && <Badge variant="warning">有未保存修改</Badge>}
          </CardTitle>
          <CardDescription className="mt-1">
            设备数按「不同来源 IP」近似统计（最近 {winMin} 分钟内跨所有服务器合并）。当前生效上限：
            {effMax > 0 ? ` ${effMax} 个 IP` : ' 不限'}
            （超限动作：{effAction === 'reject' ? '拒绝新 IP' : '仅告警'}）。
          </CardDescription>
        </div>
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              setMaxIPsInput(
                user.max_online_ips !== null && user.max_online_ips !== undefined
                  ? String(user.max_online_ips)
                  : '',
              )
              setActionInput(user.online_ip_action || '__inherit__')
              setEditingLimit((v) => !v)
            }}
          >
            <ShieldAlert className="mr-1.5 size-3.5" />
            {editingLimit ? '取消设置' : '设置上限'}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => void onlineQ.refetch()}>
            <RefreshCw className="size-3.5" />
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {editingLimit && (
          <div className="grid grid-cols-1 gap-3 rounded-[8px] border bg-muted/30 p-3 sm:grid-cols-3">
            <div className="space-y-1">
              <Label className="text-xs">最大在线 IP 数（空=继承套餐，0=不限）</Label>
              <Input
                type="number"
                min={0}
                max={1000}
                placeholder="留空继承套餐"
                value={maxIPsInput}
                onChange={(e) => setMaxIPsInput(e.target.value)}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">超限动作</Label>
              <Select
                value={actionInput}
                onChange={setActionInput}
                options={[
                  { value: '__inherit__', label: '继承套餐设置' },
                  { value: 'alert', label: '仅告警（alert）' },
                  { value: 'reject', label: '拒绝新 IP（reject）' },
                ]}
                className="w-full"
              />
            </div>
            <div className="flex items-end">
              <Button variant="default" size="sm" onClick={() => void handleSaveLimit()} disabled={updateUserM.isPending}>
                保存限制
              </Button>
            </div>
          </div>
        )}

        {ips.length === 0 ? (
          <div className="py-6 text-center text-sm text-muted-foreground">
            最近 {winMin} 分钟内暂无活跃来源 IP
          </div>
        ) : (
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>来源 IP</TableHead>
                  <TableHead>归属地 / ISP</TableHead>
                  <TableHead>服务器</TableHead>
                  <TableHead>首次 / 最近活跃</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {ips.map((item) => {
                  const loc = [item.country, item.region, item.city].filter(Boolean).join(' ')
                  const isKicked = item.kicked_until > nowSec
                  return (
                    <TableRow key={item.ip}>
                      <TableCell className="font-mono text-xs">
                        <div className="flex items-center gap-1.5">
                          <span>{item.ip}</span>
                          {isKicked && <Badge variant="destructive">已踢出封禁中</Badge>}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {loc || '-'}
                        {item.isp ? ` · ${item.isp}` : ''}
                      </TableCell>
                      <TableCell className="text-xs">
                        {item.nodes.length > 0
                          ? item.nodes.map((n) => n.name || `#${n.id}`).join(', ')
                          : '-'}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {item.first_seen > 0 ? fmtTime(item.first_seen, 'full') : '-'}
                        {' / '}
                        {item.last_seen > 0 ? fmtTime(item.last_seen, 'full') : '-'}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={kickM.isPending}
                            onClick={() => void handleKick(item.ip)}
                          >
                            <Ban className="mr-1 size-3.5" />
                            踢出 (10m)
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            className="text-destructive hover:text-destructive"
                            onClick={() => setBlockSourceIP(item.ip)}
                          >
                            <ShieldBan className="mr-1 size-3.5" />
                            屏蔽此 IP
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>

      <IPBlockAddDialog
        open={blockSourceIP !== null}
        onOpenChange={(open) => {
          if (!open) setBlockSourceIP(null)
        }}
        initialPrefix={blockSourceIP ?? ''}
        defaultDurationMin={1440}
      />
    </Card>
  )
}
