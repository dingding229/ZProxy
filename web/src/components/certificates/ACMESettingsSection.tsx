import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Globe, Mail } from 'lucide-react'
import { toast } from 'sonner'
import {
  LETS_ENCRYPT_PRODUCTION,
  LETS_ENCRYPT_STAGING,
  useACMESettings,
  useUpdateACMESettings,
} from '@/api/certificates'
import { ApiError } from '@/api/http'
import { useUnsavedGuard } from '@/lib/useDirtyForm'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { FieldError, FieldHint } from './CertShared'
import { Skeleton } from '@/components/ui/skeleton'
import { SegmentedControl } from '@/components/ui/tabs'

type DirectoryPreset = 'prod' | 'staging' | 'custom'

function detectPreset(url: string): DirectoryPreset {
  const trimmed = url.trim()
  if (!trimmed || trimmed === LETS_ENCRYPT_PRODUCTION) return 'prod'
  if (trimmed === LETS_ENCRYPT_STAGING) return 'staging'
  return 'custom'
}

export function ACMESettingsSection() {
  const settingsQ = useACMESettings()
  const updateMut = useUpdateACMESettings()

  const [preset, setPreset] = useState<DirectoryPreset>('prod')
  const [directoryUrl, setDirectoryUrl] = useState(LETS_ENCRYPT_PRODUCTION)
  const [defaultEmail, setDefaultEmail] = useState('')
  const [errMsg, setErrMsg] = useState('')

  const serverSnap = useMemo(() => {
    if (!settingsQ.data) return null
    const url = settingsQ.data.directory_url || LETS_ENCRYPT_PRODUCTION
    return {
      directoryUrl: url,
      preset: detectPreset(url),
      defaultEmail: settingsQ.data.default_email || '',
    }
  }, [settingsQ.data])

  const isDirty = Boolean(
    serverSnap &&
      (directoryUrl !== serverSnap.directoryUrl || defaultEmail !== serverSnap.defaultEmail),
  )

  const initializedRef = useRef(false)
  const dirtyRef = useRef(false)
  dirtyRef.current = isDirty
  useUnsavedGuard(isDirty)

  const syncFromServer = useCallback((s: NonNullable<typeof serverSnap>) => {
    setDirectoryUrl(s.directoryUrl)
    setPreset(s.preset)
    setDefaultEmail(s.defaultEmail)
    setErrMsg('')
  }, [])

  useEffect(() => {
    if (!serverSnap) return
    if (!initializedRef.current || !dirtyRef.current) {
      initializedRef.current = true
      syncFromServer(serverSnap)
    }
  }, [serverSnap, syncFromServer])

  const handlePresetChange = (next: DirectoryPreset) => {
    setPreset(next)
    setErrMsg('')
    if (next === 'prod') {
      setDirectoryUrl(LETS_ENCRYPT_PRODUCTION)
    } else if (next === 'staging') {
      setDirectoryUrl(LETS_ENCRYPT_STAGING)
    }
  }

  const handleSave = async () => {
    setErrMsg('')
    const url = directoryUrl.trim()
    if (!url || (!url.startsWith('https://') && !url.startsWith('http://'))) {
      setErrMsg('Directory URL 必须以 https:// 或 http:// 开头')
      return
    }
    try {
      const cleanEmail = defaultEmail.trim()
      await updateMut.mutateAsync({
        directory_url: url,
        default_email: cleanEmail,
      })
      setDirectoryUrl(url)
      setPreset(detectPreset(url))
      setDefaultEmail(cleanEmail)
      toast.success('已保存 ACME 设置')
    } catch (err) {
      setErrMsg(err instanceof ApiError ? err.message : '保存 ACME 设置失败')
    }
  }

  if (settingsQ.isLoading && !settingsQ.data) {
    return (
      <Card>
        <CardContent className="flex flex-col gap-3">
          <Skeleton className="h-6 w-44" />
          <Skeleton className="h-10 w-full max-w-lg" />
          <Skeleton className="h-10 w-full max-w-lg" />
        </CardContent>
      </Card>
    )
  }

  if (settingsQ.isError) {
    return (
      <ErrorState
        title="加载 ACME 设置失败"
        message={settingsQ.error instanceof Error ? settingsQ.error.message : '请稍后重试'}
        onRetry={() => void settingsQ.refetch()}
      />
    )
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          <span>ACME 全局设置</span>
          {isDirty && <Badge variant="warning">有未保存修改</Badge>}
        </CardTitle>
        <CardDescription>
          配置 ACME 目录地址（CA 签发端点）与默认联系邮箱，新申请与续期任务将默认使用这里的设置。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex max-w-[640px] flex-col gap-5">
        <div>
          <Label>ACME Directory 预设</Label>
          <div className="mt-1">
            <SegmentedControl
              value={preset}
              onChange={handlePresetChange}
              items={[
                { value: 'prod', label: "Let's Encrypt 生产" },
                { value: 'staging', label: "Let's Encrypt Staging" },
                { value: 'custom', label: '自定义' },
              ]}
            />
          </div>
          <FieldHint>
            测试签发流程建议先使用 Staging 环境，避免触发 Let&apos;s Encrypt 生产环境的速率限制。
          </FieldHint>
        </div>

        <div>
          <Label htmlFor="acme-dir-url">Directory URL</Label>
          <div className="relative">
            <Globe className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
            <Input
              id="acme-dir-url"
              value={directoryUrl}
              onChange={(e) => {
                setDirectoryUrl(e.target.value)
                setPreset(detectPreset(e.target.value))
              }}
              placeholder="https://acme-v02.api.letsencrypt.org/directory"
              className="tabular-mono pl-8"
            />
          </div>
        </div>

        <div>
          <Label htmlFor="acme-default-email">默认联系邮箱</Label>
          <div className="relative">
            <Mail className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
            <Input
              id="acme-default-email"
              type="email"
              value={defaultEmail}
              onChange={(e) => setDefaultEmail(e.target.value)}
              placeholder="ops@example.com"
              className="pl-8"
            />
          </div>
          <FieldHint>申请 ACME 证书时若未单独指定邮箱，将自动使用此默认邮箱。</FieldHint>
        </div>

        {errMsg && <FieldError>{errMsg}</FieldError>}

        <div className="flex items-center justify-end gap-2 pt-1">
          {isDirty && serverSnap && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={updateMut.isPending}
              onClick={() => syncFromServer(serverSnap)}
            >
              撤销
            </Button>
          )}
          <Button
            variant="default"
            size="sm"
            onClick={() => void handleSave()}
            disabled={!isDirty || updateMut.isPending}
          >
            {updateMut.isPending ? '保存中…' : '保存'}
          </Button>
        </div>
      </CardContent>
    </Card>
  )
}
