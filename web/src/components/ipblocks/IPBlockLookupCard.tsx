import { useState, type FormEvent } from 'react'
import {
  CheckCircle2,
  Search,
  ShieldBan,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import { useDeleteIPBlock, useDeleteIPBlockCandidate } from '@/api/ipBlocks'
import {
  useDeleteKickedIP,
  useIPBlockLookup,
  useIPLists,
  useUpdateIPList,
  type IPListASNItem,
} from '@/api/ipLists'
import { useDeleteSubIPBan } from '@/api/subSecurity'
import { IpWithGeo } from '@/components/IpWithGeo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { fmtTime } from '@/lib/format'
import { formatDisplayPrefix, isValidIPv4, isValidIPv6 } from '@/lib/ipBlockUtils'
import { IPBlockAddDialog } from './IPBlockAddDialog'
import { IPListFormDialog } from './IPListFormDialog'

export function IPBlockLookupCard() {
  const [input, setInput] = useState('')
  const [queryIP, setQueryIP] = useState('')
  const [inputErr, setInputErr] = useState('')
  const [blockDialogIP, setBlockDialogIP] = useState<string | null>(null)
  const [blockASNTarget, setBlockASNTarget] = useState<IPListASNItem | null>(null)

  const lookupQ = useIPBlockLookup(queryIP)
  const listsQ = useIPLists()
  const delNodeBlockM = useDeleteIPBlock()
  const updateListM = useUpdateIPList()
  const delSubBanM = useDeleteSubIPBan()
  const delKickM = useDeleteKickedIP()
  const delCandM = useDeleteIPBlockCandidate()

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    const clean = input.trim()
    if (!clean) {
      setQueryIP('')
      setInputErr('')
      return
    }
    if (!isValidIPv4(clean) && !isValidIPv6(clean)) {
      setInputErr('请输入单个合法的 IPv4 或 IPv6 地址')
      return
    }
    setInputErr('')
    if (clean === queryIP) {
      void lookupQ.refetch()
    } else {
      setQueryIP(clean)
    }
  }

  const data = lookupQ.data
  const existingASNList =
    data?.asn != null
      ? (listsQ.data ?? []).find(
          (l) => l.kind === 'asn' && l.asns.some((a) => a.asn === data.asn?.asn),
        ) ?? null
      : null
  const hasAnyHit = Boolean(
    data &&
      (data.node_blocks.length > 0 ||
        data.lists.length > 0 ||
        data.sub_bans.length > 0 ||
        data.kicks.length > 0 ||
        data.candidates.length > 0),
  )

  const refreshLookup = () => {
    void lookupQ.refetch()
  }

  return (
    <>
      <Card>
        <CardContent className="flex flex-col gap-3.5 p-4">
          <form onSubmit={handleSubmit} className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={input}
                onChange={(e) => {
                  setInput(e.target.value)
                  if (inputErr) setInputErr('')
                  if (e.target.value.trim() === '') {
                    setQueryIP('')
                  }
                }}
                placeholder="查 IP：输入单个 IPv4 或 IPv6 回车，查看它在所有封禁与白名单中的状态"
                className="h-[36px] pl-8 pr-8 font-mono text-[13px]"
                aria-label="查询 IP 屏蔽状态"
              />
              {input && (
                <button
                  type="button"
                  onClick={() => {
                    setInput('')
                    setQueryIP('')
                    setInputErr('')
                  }}
                  aria-label="清空查询"
                  className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer rounded p-0.5 text-muted-foreground hover:text-foreground"
                >
                  <X className="size-3.5" />
                </button>
              )}
            </div>
            <Button variant="outline" type="submit" size="sm" disabled={lookupQ.isFetching}>
              {lookupQ.isFetching ? '查询中…' : '查 IP'}
            </Button>
          </form>

          {inputErr && <p className="m-0 text-[12px] text-destructive">{inputErr}</p>}

          {lookupQ.isError && (
            <div className="rounded-[8px] border border-destructive/30 bg-destructive-soft px-3 py-2 text-[12px] text-destructive">
              查询失败：{lookupQ.error instanceof Error ? lookupQ.error.message : '请稍后重试'}
            </div>
          )}

          {data && (
            <div className="flex flex-col gap-3 rounded-[10px] border border-border bg-muted/25 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[13px] font-semibold text-foreground">
                    {data.ip}
                  </span>
                  <IpWithGeo ip={data.ip} geoOnly />
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {data.allow && (
                    <Badge variant="success" className="gap-1">
                      <ShieldCheck className="size-3" />
                      放行：{data.allow}
                    </Badge>
                  )}
                  {data.known_users.length > 0 && (
                    <Badge variant="info" className="gap-1">
                      <Users className="size-3" />
                      关联用户：{data.known_users.map((u) => u.name).join('、')}
                    </Badge>
                  )}
                </div>
              </div>

              {data.asn && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-muted-foreground">所属 ASN：</span>
                    <span className="font-mono font-semibold text-foreground">
                      AS{data.asn.asn}
                      {data.asn.name ? ` ${data.asn.name}` : ''}
                    </span>
                  </div>
                  {existingASNList ? (
                    <Badge variant="info">已在名单「{existingASNList.name}」中</Badge>
                  ) : (
                    <Button
                      size="xs"
                      variant="destructive-outline"
                      onClick={() => setBlockASNTarget(data.asn)}
                    >
                      <ShieldBan className="size-3" />
                      屏蔽整个 ASN
                    </Button>
                  )}
                </div>
              )}

              {!hasAnyHit ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2.5">
                  <div className="flex items-center gap-2 text-[13px] text-foreground">
                    <CheckCircle2 className="size-4 text-success" />
                    <span>未被任何规则屏蔽</span>
                  </div>
                  <Button
                    size="xs"
                    variant="destructive-outline"
                    disabled={data.protected}
                    onClick={() => setBlockDialogIP(data.ip)}
                  >
                    <ShieldBan className="size-3" />
                    屏蔽
                  </Button>
                </div>
              ) : (
                <div className="flex flex-col gap-2">
                  {data.node_blocks.map((b) => (
                    <div
                      key={`nb-${b.id}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="destructive">服务器屏蔽</Badge>
                        <span className="font-mono font-medium">
                          {formatDisplayPrefix(b.prefix)}
                        </span>
                        {!b.enabled && <Badge variant="default">已停用</Badge>}
                        {(b.reason || b.remark) && (
                          <span className="text-muted-foreground">
                            {[b.reason, b.remark].filter(Boolean).join(' · ')}
                          </span>
                        )}
                      </div>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={delNodeBlockM.isPending}
                        onClick={async () => {
                          try {
                            await delNodeBlockM.mutateAsync(b.id)
                            toast.success(`已解除服务器屏蔽 ${formatDisplayPrefix(b.prefix)}`)
                            refreshLookup()
                          } catch (err) {
                            toast.error(err instanceof Error ? err.message : '解除失败')
                          }
                        }}
                      >
                        解除屏蔽
                      </Button>
                    </div>
                  ))}

                  {data.lists.map((l) => (
                    <div
                      key={`list-${l.id}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant={l.action === 'block' ? 'destructive' : 'warning'}>
                          名单（{l.action === 'block' ? '拦截' : '仅观察'}）
                        </Badge>
                        <span className="font-medium text-foreground">{l.name}</span>
                        {!l.enabled && <Badge variant="default">已停用</Badge>}
                      </div>
                      {l.enabled && (
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={updateListM.isPending}
                          onClick={async () => {
                            try {
                              await updateListM.mutateAsync({ id: l.id, data: { enabled: false } })
                              toast.success(`已停用名单「${l.name}」`)
                              refreshLookup()
                            } catch (err) {
                              toast.error(err instanceof Error ? err.message : '操作失败')
                            }
                          }}
                        >
                          停用名单
                        </Button>
                      )}
                    </div>
                  ))}

                  {data.sub_bans.map((sb) => (
                    <div
                      key={`sb-${sb.id}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="warning">订阅封禁</Badge>
                        <span className="font-mono font-medium">{sb.ip}</span>
                        {sb.reason && <span className="text-muted-foreground">{sb.reason}</span>}
                      </div>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={delSubBanM.isPending}
                        onClick={async () => {
                          try {
                            await delSubBanM.mutateAsync(sb.id)
                            toast.success(`已解除订阅封禁 ${sb.ip}`)
                            refreshLookup()
                          } catch (err) {
                            toast.error(err instanceof Error ? err.message : '解除失败')
                          }
                        }}
                      >
                        解除封禁
                      </Button>
                    </div>
                  ))}

                  {data.kicks.map((k) => (
                    <div
                      key={`kick-${k.user_id}-${k.ip}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="warning">踢出的 IP</Badge>
                        <span className="font-medium text-foreground">
                          {k.user_name || `用户 #${k.user_id}`}
                        </span>
                        <span className="font-mono">{k.ip}</span>
                        {k.expires_at > 0 && (
                          <span className="text-muted-foreground">
                            到期：{fmtTime(k.expires_at, 'full')}
                          </span>
                        )}
                      </div>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={delKickM.isPending}
                        onClick={async () => {
                          try {
                            await delKickM.mutateAsync({ userId: k.user_id, ip: k.ip })
                            toast.success(`已取消踢出 ${k.ip}`)
                            refreshLookup()
                          } catch (err) {
                            toast.error(err instanceof Error ? err.message : '操作失败')
                          }
                        }}
                      >
                        取消踢出
                      </Button>
                    </div>
                  ))}

                  {data.candidates.map((c) => (
                    <div
                      key={`cand-${c.id}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-card px-3 py-2 text-[12px]"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="info">待确认</Badge>
                        <span className="font-mono font-medium">
                          {formatDisplayPrefix(c.prefix)}
                        </span>
                        <span className="text-muted-foreground">
                          {c.verdict === 'known_user' ? '老用户保护（未封）' : '试运行（拟屏蔽）'}
                        </span>
                      </div>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={delCandM.isPending}
                        onClick={async () => {
                          try {
                            await delCandM.mutateAsync(c.id)
                            toast.success(`已忽略待确认项 ${formatDisplayPrefix(c.prefix)}`)
                            refreshLookup()
                          } catch (err) {
                            toast.error(err instanceof Error ? err.message : '操作失败')
                          }
                        }}
                      >
                        忽略
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      <IPBlockAddDialog
        open={blockDialogIP !== null}
        onOpenChange={(open) => {
          if (!open) {
            setBlockDialogIP(null)
            if (queryIP) refreshLookup()
          }
        }}
        initialPrefix={blockDialogIP ?? ''}
        defaultDurationMin={1440}
      />

      <IPListFormDialog
        open={blockASNTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setBlockASNTarget(null)
            if (queryIP) refreshLookup()
          }
        }}
        editing={null}
        initialKind="asn"
        initialASNs={blockASNTarget ? [blockASNTarget] : []}
        initialName={
          blockASNTarget
            ? `AS${blockASNTarget.asn}${blockASNTarget.name ? ` ${blockASNTarget.name}` : ''}`
            : ''
        }
      />
    </>
  )
}
