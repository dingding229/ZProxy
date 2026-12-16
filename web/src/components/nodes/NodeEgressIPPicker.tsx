import { useMemo, useState, type KeyboardEvent } from 'react'
import { Check, Plus, X } from 'lucide-react'
import type { NodeItem } from '@/api/nodes'
import {
  buildNodeEgressCandidates,
  isValidIPLiteral,
  joinEgressIPList,
  parseEgressIPList,
} from '@/lib/forwardIp'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

export function NodeEgressIPPicker({
  id = 'edit-node-egress-ips',
  node,
  value,
  onChange,
}: {
  id?: string
  node: NodeItem
  value: string
  onChange: (next: string) => void
}) {
  const [customInput, setCustomInput] = useState('')
  const [customErr, setCustomErr] = useState('')

  const selectedList = useMemo(() => parseEgressIPList(value), [value])
  const selectedSet = useMemo(() => new Set(selectedList), [selectedList])
  const candidates = useMemo(() => buildNodeEgressCandidates(node), [node])
  const candidateSet = useMemo(() => new Set(candidates.map((c) => c.ip)), [candidates])
  const manualChips = useMemo(
    () => selectedList.filter((ip) => !candidateSet.has(ip)),
    [selectedList, candidateSet],
  )

  const toggleIP = (ip: string) => {
    if (selectedSet.has(ip)) {
      onChange(joinEgressIPList(selectedList.filter((x) => x !== ip)))
    } else {
      onChange(joinEgressIPList([...selectedList, ip]))
    }
  }

  const addCustom = () => {
    const raw = customInput.trim()
    if (!raw) return
    const entries = parseEgressIPList(raw)
    const invalid = entries.find((ip) => !isValidIPLiteral(ip))
    if (invalid) {
      setCustomErr(`「${invalid}」不是合法的 IPv4 / IPv6 地址`)
      return
    }
    setCustomErr('')
    onChange(joinEgressIPList([...selectedList, ...entries]))
    setCustomInput('')
  }

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault()
      addCustom()
    }
  }

  return (
    <div className="flex flex-col gap-2.5">
      {candidates.length > 0 && (
        <div className="flex flex-col gap-1.5">
          <div className="text-[11.5px] text-muted-foreground">
            点击勾选候选地址（来自检测到的公网 IP 与服务器上报本机地址）：
          </div>
          <div className="flex flex-wrap gap-1.5">
            {candidates.map((c) => {
              const checked = selectedSet.has(c.ip)
              const metaTag =
                c.source === 'reported'
                  ? '检测公网'
                  : [c.iface, c.scope === 'public' ? '公网' : c.scope === 'private' ? '私网' : '']
                      .filter(Boolean)
                      .join(' · ')
              return (
                <button
                  key={c.ip}
                  type="button"
                  role="checkbox"
                  aria-checked={checked}
                  onClick={() => toggleIP(c.ip)}
                  className={cn(
                    'tabular-mono inline-flex max-w-full items-center gap-1.5 rounded-[6px] border px-2.5 py-1 text-[12px] transition-colors cursor-pointer',
                    checked
                      ? 'border-primary bg-primary-soft font-medium text-primary-ink'
                      : 'border-border bg-card text-foreground hover:border-primary/50 hover:bg-muted/60',
                  )}
                >
                  <span
                    className={cn(
                      'inline-flex size-3.5 shrink-0 items-center justify-center rounded-[3px] border',
                      checked
                        ? 'border-primary bg-primary text-primary-foreground'
                        : 'border-border-strong bg-background',
                    )}
                  >
                    {checked && <Check className="size-2.5 stroke-[3]" />}
                  </span>
                  <span className="truncate">{c.ip}</span>
                  {metaTag && (
                    <span className="shrink-0 font-sans text-[10.5px] opacity-75">
                      {metaTag}
                    </span>
                  )}
                </button>
              )
            })}
          </div>
        </div>
      )}

      {manualChips.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {manualChips.map((ip) => (
            <span
              key={ip}
              className="tabular-mono inline-flex max-w-full items-center gap-1.5 rounded-[6px] border border-primary/50 bg-primary-soft px-2 py-1 text-[12px] font-medium text-primary-ink"
            >
              <span className="truncate">{ip}</span>
              <span className="shrink-0 rounded bg-card/80 px-1 py-0.2 font-sans text-[10px] font-normal text-muted-foreground">
                手动
              </span>
              <button
                type="button"
                onClick={() => toggleIP(ip)}
                aria-label={`移除出口 IP ${ip}`}
                className="inline-flex size-4 shrink-0 items-center justify-center rounded hover:bg-primary/15 cursor-pointer"
              >
                <X className="size-3" />
              </button>
            </span>
          ))}
        </div>
      )}

      <div className="flex items-center gap-2">
        <Input
          id={id}
          className="tabular-mono flex-1"
          value={customInput}
          onChange={(e) => {
            setCustomInput(e.target.value)
            if (customErr) setCustomErr('')
          }}
          onKeyDown={handleKeyDown}
          placeholder="添加自定义 IPv4 / IPv6 后按回车，例如：203.0.113.10"
          autoComplete="off"
          spellCheck={false}
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={addCustom}
          disabled={!customInput.trim()}
        >
          <Plus className="size-3.5" />
          添加
        </Button>
      </div>
      {customErr && <p className="m-0 text-[11.5px] text-destructive">{customErr}</p>}
    </div>
  )
}
