import { useEffect, useMemo, useState } from 'react'
import { AlertTriangle } from 'lucide-react'
import {
  useGeoDataCategories,
  type OutboundItem,
  type RouteRuleDraft,
  type RuleConditions,
} from '@/api/routing'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, type SelectOption } from '@/components/ui/select'

function splitList(raw: string): string[] | undefined {
  const arr = raw
    .split(/[,\n]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  return arr.length > 0 ? arr : undefined
}

const SNIFF_PROTOCOLS = ['http', 'tls', 'quic', 'bittorrent'] as const

export function RouteRuleDialog({
  open,
  onOpenChange,
  initial,
  outbounds,
  onSave,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  initial: RouteRuleDraft | null
  outbounds: OutboundItem[]
  onSave: (draft: RouteRuleDraft) => void
}) {
  const geositeCatsQ = useGeoDataCategories('geosite', open)
  const geoipCatsQ = useGeoDataCategories('geoip', open)

  const [outbound, setOutbound] = useState('direct')
  const [remark, setRemark] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [geosite, setGeosite] = useState('')
  const [geoip, setGeoip] = useState('')
  const [domainSuffix, setDomainSuffix] = useState('')
  const [domainFull, setDomainFull] = useState('')
  const [domainKeyword, setDomainKeyword] = useState('')
  const [ipCidr, setIpCidr] = useState('')
  const [ports, setPorts] = useState('')
  const [network, setNetwork] = useState('')
  const [protocols, setProtocols] = useState<string[]>([])
  const [errMsg, setErrMsg] = useState('')

  useEffect(() => {
    if (!open) return
    setErrMsg('')
    if (initial) {
      const c = initial.conditions ?? {}
      setOutbound(initial.outbound || 'direct')
      setRemark(initial.remark || '')
      setEnabled(initial.enabled)
      setGeosite((c.geosite ?? []).join(', '))
      setGeoip((c.geoip ?? []).join(', '))
      setDomainSuffix((c.domain_suffix ?? []).join(', '))
      setDomainFull((c.domain_full ?? []).join(', '))
      setDomainKeyword((c.domain_keyword ?? []).join(', '))
      setIpCidr((c.ip_cidr ?? []).join(', '))
      setPorts(c.ports ?? '')
      setNetwork(c.network ?? '')
      setProtocols(c.protocols ?? [])
    } else {
      setOutbound('direct')
      setRemark('')
      setEnabled(true)
      setGeosite('')
      setGeoip('')
      setDomainSuffix('')
      setDomainFull('')
      setDomainKeyword('')
      setIpCidr('')
      setPorts('')
      setNetwork('')
      setProtocols([])
    }
  }, [open, initial])

  const outboundOptions: SelectOption[] = useMemo(
    () => [
      { value: 'direct', label: 'direct（直连）' },
      { value: 'block', label: 'block（屏蔽拒绝）' },
      ...outbounds.map((o) => ({
        value: o.tag,
        label: `${o.name} (${o.tag})`,
        badge: o.node_id ? '单节点' : '全局',
      })),
    ],
    [outbounds],
  )

  const geositeHints = useMemo(() => (geositeCatsQ.data ?? []).slice(0, 12), [geositeCatsQ.data])
  const geoipHints = useMemo(() => (geoipCatsQ.data ?? []).slice(0, 12), [geoipCatsQ.data])

  const appendChip = (current: string, setter: (v: string) => void, val: string) => {
    const list = splitList(current) ?? []
    if (!list.includes(val)) {
      setter([...list, val].join(', '))
    }
  }

  const toggleProto = (p: string) => {
    setProtocols((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]))
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    const conditions: RuleConditions = {}
    const gs = splitList(geosite)
    const gi = splitList(geoip)
    const ds = splitList(domainSuffix)
    const df = splitList(domainFull)
    const dk = splitList(domainKeyword)
    const ic = splitList(ipCidr)
    if (gs) conditions.geosite = gs
    if (gi) conditions.geoip = gi
    if (ds) conditions.domain_suffix = ds
    if (df) conditions.domain_full = df
    if (dk) conditions.domain_keyword = dk
    if (ic) conditions.ip_cidr = ic
    if (ports.trim()) conditions.ports = ports.trim()
    if (network) conditions.network = network
    if (protocols.length > 0) conditions.protocols = protocols

    if (Object.keys(conditions).length === 0) {
      setErrMsg('请至少填写一项匹配条件（域名、GeoSite、IP/CIDR、GeoIP、端口或协议）')
      return
    }

    onSave({
      id: initial?.id,
      enabled,
      outbound,
      conditions,
      remark: remark.trim(),
    })
    onOpenChange(false)
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      dirty={
        initial
          ? remark !== (initial.remark ?? '') ||
            outbound !== initial.outbound ||
            enabled !== initial.enabled ||
            geosite !== (initial.conditions.geosite ?? []).join(', ') ||
            geoip !== (initial.conditions.geoip ?? []).join(', ') ||
            domainSuffix !== (initial.conditions.domain_suffix ?? []).join(', ') ||
            domainFull !== (initial.conditions.domain_full ?? []).join(', ') ||
            domainKeyword !== (initial.conditions.domain_keyword ?? []).join(', ') ||
            ipCidr !== (initial.conditions.ip_cidr ?? []).join(', ') ||
            ports !== (initial.conditions.ports ?? '')
          : Boolean(
              remark.trim() ||
                geosite.trim() ||
                geoip.trim() ||
                domainSuffix.trim() ||
                domainFull.trim() ||
                domainKeyword.trim() ||
                ipCidr.trim() ||
                ports.trim(),
            )
      }
      wide
      title={initial ? '编辑分流规则' : '新增分流规则'}
      description="规则按从上到下顺序匹配，命中第一条即按目标出站转发（编辑后需点击「保存并热下发」生效）"
      footer={({ requestClose }) => (
        <>
          <Button variant="outline" onClick={requestClose}>
            取消
          </Button>
          <Button variant="default" type="submit" form="route-rule-form">
            确定
          </Button>
        </>
      )}
    >
      <form id="route-rule-form" onSubmit={handleSubmit} className="flex flex-col gap-3.5">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label>目标出站</Label>
            <Select value={outbound} onChange={setOutbound} options={outboundOptions} />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rr-remark">规则备注（可选）</Label>
            <Input
              id="rr-remark"
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              placeholder="例如：AI 域名走 WARP"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rr-geosite">GeoSite 分类（逗号分隔）</Label>
            <Input
              id="rr-geosite"
              className="tabular-mono"
              value={geosite}
              onChange={(e) => setGeosite(e.target.value)}
              placeholder="例如：openai, netflix, cn"
            />
            {geositeHints.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {geositeHints.map((c) => (
                  <button
                    key={c}
                    type="button"
                    onClick={() => appendChip(geosite, setGeosite, c)}
                    className="tabular-mono rounded border border-border bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground hover:border-primary hover:text-primary-ink cursor-pointer"
                  >
                    +{c}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rr-geoip">GeoIP 国家/分类（逗号分隔）</Label>
            <Input
              id="rr-geoip"
              className="tabular-mono"
              value={geoip}
              onChange={(e) => setGeoip(e.target.value)}
              placeholder="例如：cn, private"
            />
            {geoipHints.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {geoipHints.map((c) => (
                  <button
                    key={c}
                    type="button"
                    onClick={() => appendChip(geoip, setGeoip, c)}
                    className="tabular-mono rounded border border-border bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground hover:border-primary hover:text-primary-ink cursor-pointer"
                  >
                    +{c}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rr-ds">域名后缀（domain_suffix）</Label>
            <Input
              id="rr-ds"
              className="tabular-mono"
              value={domainSuffix}
              onChange={(e) => setDomainSuffix(e.target.value)}
              placeholder="example.com, openai.com"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rr-df">完整域名（domain_full）</Label>
            <Input
              id="rr-df"
              className="tabular-mono"
              value={domainFull}
              onChange={(e) => setDomainFull(e.target.value)}
              placeholder="api.example.com"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rr-dk">域名关键字（domain_keyword）</Label>
            <Input
              id="rr-dk"
              className="tabular-mono"
              value={domainKeyword}
              onChange={(e) => setDomainKeyword(e.target.value)}
              placeholder="google, cloudflare"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rr-cidr">IP / CIDR（ip_cidr）</Label>
            <Input
              id="rr-cidr"
              className="tabular-mono"
              value={ipCidr}
              onChange={(e) => setIpCidr(e.target.value)}
              placeholder="10.0.0.0/8, 192.168.0.0/16"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="rr-ports">目标端口（ports）</Label>
            <Input
              id="rr-ports"
              className="tabular-mono"
              value={ports}
              onChange={(e) => setPorts(e.target.value)}
              placeholder="例如：80,443,8000-8080"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label>传输层协议（network）</Label>
            <Select
              value={network}
              onChange={setNetwork}
              options={[
                { value: '', label: '全部（TCP + UDP）' },
                { value: 'tcp', label: '仅 TCP' },
                { value: 'udp', label: '仅 UDP' },
              ]}
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-border bg-muted/30 px-3 py-2.5">
          <div className="flex flex-wrap items-center gap-3 text-[12.5px]">
            <span className="font-medium text-foreground">嗅探协议：</span>
            {SNIFF_PROTOCOLS.map((p) => (
              <label key={p} className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={protocols.includes(p)}
                  onChange={() => toggleProto(p)}
                  className="size-3.5 accent-primary"
                />
                <span className="tabular-mono">{p}</span>
              </label>
            ))}
          </div>
          <label className="inline-flex items-center gap-1.5 text-[12.5px] cursor-pointer">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="size-3.5 accent-primary"
            />
            <span>启用此规则</span>
          </label>
        </div>

        {errMsg && (
          <div className="flex items-start gap-2 rounded-[8px] border border-destructive-border bg-destructive-soft px-3 py-2 text-[12.5px] text-destructive">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>{errMsg}</span>
          </div>
        )}
      </form>
    </Dialog>
  )
}
