import { useMemo, useState } from 'react'
import { Check, Copy, Info, QrCode, Search } from 'lucide-react'
import { useUserSubscription } from '@/api/subscriptions'
import { useCopyFeedback } from '@/lib/clipboard'
import {
  NODE_LINK_TARGETS,
  collectCopyableNodeLinks,
  filterAndSortNodeLinks,
  hasUsableNodeLink,
  supportsNodeLinkQR,
  type NodeLinkTarget,
} from '@/lib/nodeLinks'
import { cn } from '@/lib/utils'
import { Badge, ProtocolBadge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { ErrorState } from '@/components/ui/error-state'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'

export function UserNodeLinksTab({
  userId,
  onShowQR,
}: {
  userId: number
  onShowQR: (qr: { title: string; url: string }) => void
}) {
  const [target, setTarget] = useState<NodeLinkTarget>('surge')
  const [search, setSearch] = useState('')
  const { copied: copiedAll, copy: copyAll } = useCopyFeedback(1600)

  const q = useUserSubscription(userId, {
    preview: true,
    target,
    enabled: true,
  })

  // 切换格式时，若缓存尚未返回当前 target 的数据，显示骨架而不短暂展示上一种格式的链接
  const isWaitingForTarget =
    q.isLoading || (q.isFetching && (!q.data || (q.data.target && q.data.target !== target)))

  const rawNodes = useMemo(
    () => (isWaitingForTarget ? [] : (q.data?.nodes ?? [])),
    [isWaitingForTarget, q.data?.nodes],
  )

  const visibleNodes = useMemo(
    () => filterAndSortNodeLinks(rawNodes, search),
    [rawNodes, search],
  )

  const copyable = useMemo(
    () => collectCopyableNodeLinks(visibleNodes),
    [visibleNodes],
  )

  const showQR = supportsNodeLinkQR(target)

  const handleCopyAll = async () => {
    if (copyable.count === 0) return
    await copyAll(copyable.text, `${copyable.count} 条节点链接`)
  }

  return (
    <div className="flex min-w-0 flex-col gap-3.5" data-node-links-tab="">
      {/* 顶部安全与范围说明 */}
      <div className="flex items-start gap-2 rounded-[8px] border border-primary/30 bg-primary-soft px-3 py-2 text-[12px] leading-relaxed text-primary-ink">
        <Info className="mt-0.5 size-4 shrink-0" />
        <span>
          链接包含该用户的专属凭据，请勿公开；重置凭据后需重新复制。仅包含 ZProxy 自身节点，不含用户自己添加的外部节点。
        </span>
      </div>

      {/* 格式选择 */}
      <div className="flex flex-wrap gap-1.5" role="group" aria-label="节点链接格式">
        {NODE_LINK_TARGETS.map((t) => {
          const active = target === t.value
          return (
            <button
              key={t.value}
              type="button"
              data-node-link-target={t.value}
              aria-pressed={active}
              onClick={() => setTarget(t.value)}
              className={cn(
                'inline-flex cursor-pointer items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[12px] transition-colors',
                active
                  ? 'border-primary bg-primary-soft font-semibold text-primary-ink'
                  : 'border-border bg-background text-foreground-secondary hover:border-border-strong hover:bg-muted',
              )}
            >
              {t.label}
            </button>
          )
        })}
      </div>

      {/* 搜索与复制全部 */}
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative min-w-0 flex-1 sm:max-w-[320px]">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-subtle" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="按节点名称过滤…"
            aria-label="按节点名称过滤"
            className="h-8 pl-8 text-[12.5px]"
          />
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={isWaitingForTarget || copyable.count === 0}
          onClick={() => void handleCopyAll()}
          data-copy-all-node-links=""
          className="shrink-0"
        >
          {copiedAll ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
          {copiedAll ? `已复制 (${copyable.count})` : `复制全部 (${copyable.count})`}
        </Button>
      </div>

      {isWaitingForTarget ? (
        <div className="flex flex-col gap-2.5">
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-20 w-full" />
        </div>
      ) : q.isError ? (
        <ErrorState
          title="加载节点链接失败"
          message={q.error instanceof Error ? q.error.message : '请稍后重试'}
          onRetry={() => void q.refetch()}
        />
      ) : rawNodes.length === 0 ? (
        <div className="rounded-[8px] border border-dashed border-border bg-muted/20 px-4 py-8 text-center text-[12.5px] text-muted-foreground">
          该用户暂无可展开的启用节点（请检查服务器/入站启用状态与用户套餐授权）
        </div>
      ) : visibleNodes.length === 0 ? (
        <div className="rounded-[8px] border border-dashed border-border bg-muted/20 px-4 py-8 text-center text-[12.5px] text-muted-foreground">
          没有匹配「{search.trim()}」的节点
        </div>
      ) : (
        <div className="flex min-w-0 flex-col gap-2.5">
          {visibleNodes.map((n, idx) => {
            const usable = hasUsableNodeLink(n)
            return (
              <div
                key={`${n.name}-${n.entry}-${n.protocol}-${idx}`}
                data-node-link-item={usable ? 'supported' : 'unsupported'}
                className={cn(
                  'flex min-w-0 flex-col gap-2 rounded-[10px] border border-border p-3',
                  usable ? 'bg-card' : 'bg-muted/35 opacity-80',
                )}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <span className="break-words text-[13px] font-semibold text-foreground">
                      {n.name}
                    </span>
                    {n.entry === 'relay' ? (
                      <Badge variant="info" className="text-[10.5px]">
                        中转{n.relay_node ? ` · ${n.relay_node}` : ''}
                      </Badge>
                    ) : n.entry === 'external' ? (
                      <Badge variant="warning" className="text-[10.5px]">
                        外部{n.relay_node ? ` · ${n.relay_node}` : ''}
                      </Badge>
                    ) : (
                      <Badge className="text-[10.5px]">直连</Badge>
                    )}
                    <ProtocolBadge protocol={n.protocol} />
                  </div>

                  {usable && (
                    <div className="flex shrink-0 items-center gap-1.5">
                      <CopyButton value={n.link} label="复制" />
                      {showQR && (
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          onClick={() => onShowQR({ title: n.name, url: n.link })}
                        >
                          <QrCode className="size-3.5" />
                          二维码
                        </Button>
                      )}
                    </div>
                  )}
                </div>

                {usable ? (
                  <pre
                    data-node-link-text=""
                    className="tabular-mono m-0 min-w-0 whitespace-pre-wrap break-all rounded-[6px] border border-border bg-muted/40 px-2.5 py-2 text-[11.5px] leading-relaxed text-foreground select-all"
                  >
                    {n.link}
                  </pre>
                ) : (
                  <div className="text-[12px] text-muted-foreground">
                    {n.reason || '当前格式暂不支持该节点'}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
