import { useEffect, useMemo, useState } from 'react'
import { Info, Save, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { useIPBlockSettings, useUpdateIPBlockSettings } from '@/api/ipBlocks'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { SwitchField } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/tabs'
import { parseIPBlockLines } from '@/lib/ipBlockUtils'

function parseIntInRange(raw: string, min: number, max: number): number | null {
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) return null
  const n = Number(trimmed)
  if (!Number.isInteger(n) || n < min || n > max) return null
  return n
}

export function IPBlockAutoSettingsCard() {
  const settingsQ = useIPBlockSettings()
  const updateM = useUpdateIPBlockSettings()

  const [autoEnabled, setAutoEnabled] = useState(false)
  const [failThreshold, setFailThreshold] = useState('20')
  const [scanPorts, setScanPorts] = useState('8')
  const [windowMin, setWindowMin] = useState('10')
  const [banMin, setBanMin] = useState('60')
  const [autoScope, setAutoScope] = useState<'node' | 'all'>('node')
  const [whitelistText, setWhitelistText] = useState('')
  const [dirty, setDirty] = useState(false)

  useEffect(() => {
    const d = settingsQ.data
    if (!d) return
    setAutoEnabled(d.auto_enabled)
    setFailThreshold(String(d.fail_threshold))
    setScanPorts(String(d.scan_ports))
    setWindowMin(String(d.window_min))
    setBanMin(String(d.ban_min))
    setAutoScope(d.auto_scope)
    setWhitelistText((d.whitelist ?? []).join('\n'))
    setDirty(false)
  }, [settingsQ.data])

  const parsedWhitelist = useMemo(() => parseIPBlockLines(whitelistText), [whitelistText])

  const failVal = parseIntInRange(failThreshold, 5, 1000)
  const scanVal = parseIntInRange(scanPorts, 3, 32)
  const winVal = parseIntInRange(windowMin, 1, 60)
  const banVal = parseIntInRange(banMin, 5, 43200)

  const formValid =
    failVal !== null &&
    scanVal !== null &&
    winVal !== null &&
    banVal !== null &&
    parsedWhitelist.invalid.length === 0

  const handleSave = async () => {
    if (!formValid || failVal === null || scanVal === null || winVal === null || banVal === null) {
      toast.error('请检查自动屏蔽参数是否在允许范围内')
      return
    }
    try {
      await updateM.mutateAsync({
        auto_enabled: autoEnabled,
        fail_threshold: failVal,
        scan_ports: scanVal,
        window_min: winVal,
        ban_min: banVal,
        auto_scope: autoScope,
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
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-muted-foreground" />
            自动屏蔽设置
          </CardTitle>
          <CardDescription>
            节点自动检测认证暴力尝试与端口扫描行为，触发阈值后自动封禁来源 IP
          </CardDescription>
        </div>
        <Button
          size="sm"
          onClick={() => void handleSave()}
          disabled={!dirty || !formValid || updateM.isPending || settingsQ.isLoading}
        >
          <Save className="size-3.5" />
          {updateM.isPending ? '保存中...' : '保存设置'}
        </Button>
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
            <SwitchField
              title="启用自动屏蔽"
              description="开启后，各节点将按下方阈值自动检测并封禁恶意来源 IP"
              checked={autoEnabled}
              onChange={(v) => {
                setAutoEnabled(v)
                setDirty(true)
              }}
            />

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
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
                  窗口内连续认证失败次数（默认 20）
                </span>
                {failVal === null && (
                  <span className="text-[11px] text-destructive">请输入 5–1000 的整数</span>
                )}
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="auto-scan-ports">端口扫描阈值（3–32）</Label>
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
                  窗口内探测的不同端口数（默认 8）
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
                  { value: 'node', label: '仅触发节点（推荐）' },
                  { value: 'all', label: '同步屏蔽全部节点' },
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
                  在统计窗口内连续认证失败次数达到阈值，或短时间内探测多个不同监听端口的外部来源 IP。
                </p>
                <p className="m-0 opacity-90">
                  <strong>永远不会被自动屏蔽：</strong>
                  回环地址（127.0.0.0/8、::1）、主控与所有系统节点自身 IP、上方白名单中的 IP/网段、私网与保留地址段，以及最近 24 小时内有过成功认证的来源 IP（避免误伤正常用户）。
                </p>
              </div>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}
