import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Info } from 'lucide-react'
import { toast } from 'sonner'
import {
  useIPBlockSettings,
  useUpdateIPBlockSettings,
  type IPBlockAutoMode,
  type IPBlockSettings,
} from '@/api/ipBlocks'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'
import { parseIPBlockLines } from '@/lib/ipBlockUtils'

function parseIntInRange(raw: string, min: number, max: number): number | null {
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) return null
  const n = Number(trimmed)
  if (!Number.isInteger(n) || n < min || n > max) return null
  return n
}

const AUTO_MODE_HINTS: Record<IPBlockAutoMode, string> = {
  off: '关闭：不自动检测或屏蔽来源 IP，仅执行手动添加的屏蔽规则。',
  observe: '试运行：仅将触发阈值的来源 IP 记入「待确认」列表，不实际拦截也不发告警，便于开启前评估误伤风险。',
  enforce: '启用：触发阈值时自动屏蔽来源 IP；命中老用户 IP 保护的来源不封禁，仍会记入「待确认」列表供核查。',
}

export function IPBlockAutoSettingsCard() {
  const settingsQ = useIPBlockSettings()
  const updateM = useUpdateIPBlockSettings()

  const [autoMode, setAutoMode] = useState<IPBlockAutoMode>('off')
  const [failThreshold, setFailThreshold] = useState('20')
  const [scanPorts, setScanPorts] = useState('8')
  const [windowMin, setWindowMin] = useState('10')
  const [banMin, setBanMin] = useState('60')
  const [autoScope, setAutoScope] = useState<'node' | 'all'>('node')
  const [knownIpDays, setKnownIpDays] = useState('30')
  const [ipv6Prefix, setIpv6Prefix] = useState<'64' | '128'>('64')
  const [whitelistText, setWhitelistText] = useState('')
  const [dirty, setDirty] = useState(false)

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  dirtyRef.current = dirty
  useUnsavedGuard(dirty)

  const syncFromServer = useCallback((d: IPBlockSettings) => {
    setAutoMode(d.auto_mode)
    setFailThreshold(String(d.fail_threshold))
    setScanPorts(String(d.scan_ports))
    setWindowMin(String(d.window_min))
    setBanMin(String(d.ban_min))
    setAutoScope(d.auto_scope)
    setKnownIpDays(String(d.known_ip_days))
    setIpv6Prefix(d.ipv6_prefix === 128 ? '128' : '64')
    setWhitelistText((d.whitelist ?? []).join('\n'))
    setDirty(false)
  }, [])

  useEffect(() => {
    const d = settingsQ.data
    if (!d) return
    if (!initializedRef.current || !dirtyRef.current) {
      initializedRef.current = true
      syncFromServer(d)
    }
  }, [settingsQ.data, syncFromServer])

  const parsedWhitelist = useMemo(() => parseIPBlockLines(whitelistText), [whitelistText])

  const failVal = parseIntInRange(failThreshold, 5, 1000)
  const scanVal = parseIntInRange(scanPorts, 3, 32)
  const winVal = parseIntInRange(windowMin, 1, 60)
  const banVal = parseIntInRange(banMin, 5, 43200)
  const knownDaysVal = parseIntInRange(knownIpDays, 0, 90)

  const formValid =
    failVal !== null &&
    scanVal !== null &&
    winVal !== null &&
    banVal !== null &&
    knownDaysVal !== null &&
    parsedWhitelist.invalid.length === 0

  const handleSave = async () => {
    if (
      !formValid ||
      failVal === null ||
      scanVal === null ||
      winVal === null ||
      banVal === null ||
      knownDaysVal === null
    ) {
      toast.error('请检查自动屏蔽参数是否在允许范围内')
      return
    }
    try {
      await updateM.mutateAsync({
        auto_mode: autoMode,
        fail_threshold: failVal,
        scan_ports: scanVal,
        window_min: winVal,
        ban_min: banVal,
        auto_scope: autoScope,
        known_ip_days: knownDaysVal,
        ipv6_prefix: ipv6Prefix === '128' ? 128 : 64,
        whitelist: parsedWhitelist.valid,
      })
      toast.success('自动屏蔽设置已保存')
      setDirty(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : '保存设置失败')
    }
  }

  return (
    <Card>
      <CardHeader className="flex-wrap gap-3">
        <div>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <span>自动屏蔽设置</span>
            {dirty && <Badge variant="warning">有未保存修改</Badge>}
          </CardTitle>
          <CardDescription>
            服务器自动统计认证失败与多端口认证失败行为，支持先试运行观察再开启自动封禁
          </CardDescription>
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-5">
        {settingsQ.isLoading ? (
          <div className="flex flex-col gap-3">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-24 w-full" />
          </div>
        ) : settingsQ.isError ? (
          <ErrorState
            title="加载自动屏蔽设置失败"
            message={settingsQ.error instanceof Error ? settingsQ.error.message : '请稍后重试'}
            onRetry={() => void settingsQ.refetch()}
          />
        ) : (
          <>
            <div className="flex flex-col gap-2">
              <Label>自动屏蔽模式</Label>
              <SegmentedControl
                value={autoMode}
                onChange={(v) => {
                  setAutoMode(v)
                  setDirty(true)
                }}
                items={[
                  { value: 'off', label: '关闭' },
                  { value: 'observe', label: '试运行' },
                  { value: 'enforce', label: '启用' },
                ]}
              />
              <p className="m-0 text-[12px] text-muted-foreground">{AUTO_MODE_HINTS[autoMode]}</p>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="auto-fail-threshold">认证失败阈值（5–1000）</Label>
                <Input
                  id="auto-fail-threshold"
                  type="number"
                  min={5}
                  max={1000}
                  value={failThreshold}
                  onChange={(e) => {
                    setFailThreshold(e.target.value)
                    setDirty(true)
                  }}
                />
                <span className="text-[11px] text-muted-foreground">
                  窗口内累计认证失败次数（默认 20）
                </span>
                {failVal === null && (
                  <span className="text-[11px] text-destructive">请输入 5–1000 的整数</span>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="auto-scan-ports">多端口认证失败阈值（3–32）</Label>
                <Input
                  id="auto-scan-ports"
                  type="number"
                  min={3}
                  max={32}
                  value={scanPorts}
                  onChange={(e) => {
                    setScanPorts(e.target.value)
                    setDirty(true)
                  }}
                />
                <span className="text-[11px] text-muted-foreground">
                  窗口内认证失败涉及的不同端口数（默认 8；Snell 不参与，Xray 入站仅按次数统计）
                </span>
                {scanVal === null && (
                  <span className="text-[11px] text-destructive">请输入 3–32 的整数</span>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="auto-window-min">统计窗口（分钟，1–60）</Label>
                <Input
                  id="auto-window-min"
                  type="number"
                  min={1}
                  max={60}
                  value={windowMin}
                  onChange={(e) => {
                    setWindowMin(e.target.value)
                    setDirty(true)
                  }}
                />
                <span className="text-[11px] text-muted-foreground">
                  滑动统计时间范围（默认 10 分钟）
                </span>
                {winVal === null && (
                  <span className="text-[11px] text-destructive">请输入 1–60 的整数</span>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="auto-ban-min">自动屏蔽时长（分钟，5–43200）</Label>
                <Input
                  id="auto-ban-min"
                  type="number"
                  min={5}
                  max={43200}
                  value={banMin}
                  onChange={(e) => {
                    setBanMin(e.target.value)
                    setDirty(true)
                  }}
                />
                <span className="text-[11px] text-muted-foreground">
                  到期后自动解除（默认 60 分钟）
                </span>
                {banVal === null && (
                  <span className="text-[11px] text-destructive">请输入 5–43200 的整数</span>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="auto-known-ip-days">保护老用户 IP（天，0–90）</Label>
                <Input
                  id="auto-known-ip-days"
                  type="number"
                  min={0}
                  max={90}
                  value={knownIpDays}
                  onChange={(e) => {
                    setKnownIpDays(e.target.value)
                    setDirty(true)
                  }}
                />
                <span className="text-[11px] text-muted-foreground">
                  近 N 天内有已认证用户的 IP 不自动屏蔽（默认 30，0 表示不保护）
                </span>
                {knownDaysVal === null && (
                  <span className="text-[11px] text-destructive">请输入 0–90 的整数</span>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label>IPv6 屏蔽范围</Label>
                <SegmentedControl
                  value={ipv6Prefix}
                  onChange={(v) => {
                    setIpv6Prefix(v)
                    setDirty(true)
                  }}
                  items={[
                    { value: '64', label: '/64 网段（推荐）' },
                    { value: '128', label: '单个 IP（/128）' },
                  ]}
                />
                <span className="text-[11px] text-muted-foreground">
                  自动屏蔽 IPv6 时的聚合前缀；段内有老用户时整体保护
                </span>
              </div>
            </div>

            <div className="flex flex-col gap-2">
              <Label>自动屏蔽生效范围</Label>
              <SegmentedControl
                value={autoScope}
                onChange={(v) => {
                  setAutoScope(v)
                  setDirty(true)
                }}
                items={[
                  { value: 'node', label: '仅触发服务器（推荐）' },
                  { value: 'all', label: '同步屏蔽全部服务器' },
                ]}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="auto-whitelist">白名单 IP / CIDR（每行一条）</Label>
              <textarea
                id="auto-whitelist"
                rows={3}
                value={whitelistText}
                onChange={(e) => {
                  setWhitelistText(e.target.value)
                  setDirty(true)
                }}
                placeholder={'203.0.113.10\n198.51.100.0/24'}
                className="w-full rounded-[6px] border border-input bg-card px-3 py-2 font-mono text-[12px] leading-relaxed text-foreground placeholder:text-muted-foreground focus:border-primary focus:outline-none focus:ring-2 focus:ring-ring/20"
              />
              {parsedWhitelist.invalid.length > 0 && (
                <div className="rounded-[8px] border border-destructive/30 bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
                  {parsedWhitelist.invalid.slice(0, 3).map((item) => (
                    <div key={`${item.line}-${item.raw}`} className="font-mono text-[11px]">
                      第 {item.line} 行「{item.raw}」：{item.reason}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="flex items-start gap-2.5 rounded-[10px] border border-primary/25 bg-primary-soft px-4 py-3 text-[12px] leading-relaxed text-primary-ink">
              <Info className="mt-0.5 size-4 shrink-0" />
              <div className="flex flex-col gap-1">
                <div className="font-semibold">哪些 IP 会被自动屏蔽，哪些永远不会？</div>
                <p className="m-0 opacity-90">
                  <strong>会触发自动屏蔽：</strong>
                  在统计窗口内累计认证失败次数达到阈值，或认证失败涉及多个不同监听端口的外部来源 IP（Snell 不参与多端口统计，Xray 入站仅按累计次数统计）。
                </p>
                <p className="m-0 opacity-90">
                  <strong>永远不会被自动屏蔽：</strong>
                  回环地址（127.0.0.0/8、::1）、主控与所有系统服务器自身 IP、上方白名单中的 IP/网段、私网与保留地址段，以及近 {knownDaysVal ?? 30} 天内有已认证记录的老用户 IP（命中老用户保护时仅记入「待确认」列表，避免套餐到期重连等场景误伤）。
                </p>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-1">
              {dirty && settingsQ.data && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={updateM.isPending}
                  onClick={() => syncFromServer(settingsQ.data)}
                >
                  撤销
                </Button>
              )}
              <Button
                variant="default"
                size="sm"
                onClick={() => void handleSave()}
                disabled={!dirty || !formValid || updateM.isPending || settingsQ.isLoading}
              >
                {updateM.isPending ? '保存中…' : '保存'}
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}
