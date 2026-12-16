import type { UseFormSetError } from 'react-hook-form'
import type { ApiError } from '@/api/http'
import type { Inbound } from '@/api/types'
import type { SecurityId } from '@/lib/protocols'
import type { InboundFormValues, InboundSectionAdapter, SectionContext } from '../types'
import { certCoversDomain, isTlsServerNameApiError, isValidTlsDomain, normalizeTlsDomain } from './tlsDomain'

const DOMAIN_RE =
  /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/
const HEX_RE = /^[0-9a-fA-F]*$/

export const tlsSecurityAdapter: InboundSectionAdapter = {
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    const sec = (s.security && typeof s.security === 'object' ? (s.security as Record<string, unknown>) : null)
    const src = sec ?? s
    const rawCertId = typeof src.cert_id === 'number' && src.cert_id > 0 ? src.cert_id : inbound.cert_ref?.id ?? null
    const rawServerName = typeof src.server_name === 'string' ? src.server_name : ''
    const initCertDomains =
      inbound.cert_ref?.domains && inbound.cert_ref.domains.length > 0
        ? inbound.cert_ref.domains
        : inbound.cert_info?.sans && inbound.cert_info.sans.length > 0
          ? inbound.cert_info.sans
          : inbound.cert_info?.subject_cn
            ? [inbound.cert_info.subject_cn]
            : []
    target.tls = {
      certMode: rawCertId ? 'library' : 'paste',
      certId: rawCertId,
      serverName: rawServerName,
      selfSignedHost: inbound.cert_info?.subject_cn ?? '',
      certDomains: initCertDomains,
      certPem: rawCertId ? '' : typeof src.cert_pem === 'string' ? src.cert_pem : '',
      keyPem: '',
      alpn: Array.isArray(src.alpn) ? src.alpn.map(String).join(', ') : '',
      certInfo: inbound.cert_info ?? null,
    }
  },

  validate(values, ctx, setError) {
    let ok = true
    if (values.tls.certMode === 'library') {
      if (!values.tls.certId || values.tls.certId <= 0) {
        setError('tls.certId', { message: '请从证书库选择一张证书' })
        ok = false
      }
    } else {
      const certPem = values.tls.certPem.trim()
      const keyPem = values.tls.keyPem.trim()
      if (!certPem) {
        setError('tls.certPem', { message: '请先生成自签证书或粘贴证书 PEM' })
        ok = false
      }
      if (!ctx.isEdit && !keyPem) {
        setError('tls.keyPem', { message: '请先生成自签证书或粘贴私钥 PEM' })
        ok = false
      }
    }
    const rawSN = values.tls.serverName.trim()
    if (rawSN) {
      if (!isValidTlsDomain(rawSN)) {
        setError('tls.serverName', { message: '服务器域名格式无效，请填写合法域名（如 hk.example.com）' })
        ok = false
      } else if (
        values.tls.certDomains.length > 0 &&
        !certCoversDomain(values.tls.certDomains, rawSN)
      ) {
        setError('tls.serverName', {
          message: `服务器域名「${normalizeTlsDomain(rawSN)}」未被当前证书覆盖（通配符仅匹配一级子域；证书域名：${values.tls.certDomains.join(', ')}）`,
        })
        ok = false
      }
    }
    return ok
  },

  serialize(values) {
    const sn = normalizeTlsDomain(values.tls.serverName)
    if (values.tls.certMode === 'library' && values.tls.certId && values.tls.certId > 0) {
      return {
        cert_id: values.tls.certId,
        ...(sn ? { server_name: sn } : {}),
      }
    }
    const certPem = values.tls.certPem.trim()
    const keyPem = values.tls.keyPem.trim()
    return {
      cert_pem: certPem,
      ...(keyPem ? { key_pem: keyPem } : {}),
      ...(sn ? { server_name: sn } : {}),
    }
  },

  mapApiError(err, setError) {
    const msg = err.message || '证书配置无效'
    const lower = msg.toLowerCase()
    if (isTlsServerNameApiError(msg)) {
      setError('tls.serverName', { message: msg })
      return true
    }
    if (
      lower.includes('cert_id') ||
      err.code === 'cert_not_found' ||
      err.code === 'cert_needs_reentry'
    ) {
      setError('tls.certId', { message: msg })
      return true
    }
    if (lower.includes('key_pem') && !lower.includes('cert_pem')) {
      setError('tls.keyPem', { message: msg })
      return true
    }
    if (
      lower.includes('cert_pem') ||
      lower.includes('certificate') ||
      lower.includes('x509') ||
      lower.includes('expired')
    ) {
      setError('tls.certPem', { message: msg })
      return true
    }
    return false
  },
}

export const realitySecurityAdapter: InboundSectionAdapter = {
  parseFromInbound(inbound, target) {
    const s = inbound.settings ?? {}
    const secObj = s.security && typeof s.security === 'object' ? (s.security as Record<string, unknown>) : null
    const realityObj =
      (secObj?.reality && typeof secObj.reality === 'object'
        ? (secObj.reality as Record<string, unknown>)
        : null) ??
      (s.reality && typeof s.reality === 'object' ? (s.reality as Record<string, unknown>) : null) ??
      s

    const rawCertId =
      (typeof secObj?.cert_id === 'number' && secObj.cert_id > 0 ? secObj.cert_id : null) ??
      (typeof s.cert_id === 'number' && s.cert_id > 0 ? s.cert_id : null) ??
      inbound.cert_ref?.id ??
      null

    const rawDecoyMode = typeof realityObj.decoy_mode === 'string' ? realityObj.decoy_mode : ''
    const decoyMode: 'default' | 'static' | 'proxy' =
      rawDecoyMode === 'static' || rawDecoyMode === 'proxy' ? rawDecoyMode : 'default'

    target.reality = {
      mode: rawCertId ? 'self' : 'other',
      certId: rawCertId,
      dest: typeof realityObj.dest === 'string' ? realityObj.dest : '',
      serverNames: Array.isArray(realityObj.server_names)
        ? realityObj.server_names.map(String).join(', ')
        : '',
      shortIds: Array.isArray(realityObj.short_ids)
        ? realityObj.short_ids.map(String).join(', ')
        : '',
      privateKey: typeof realityObj.private_key === 'string' ? realityObj.private_key : '',
      publicKey: inbound.public_key ?? '',
      decoyMode,
      decoyStaticDir: typeof realityObj.decoy_static_dir === 'string' ? realityObj.decoy_static_dir : '',
      decoyUpstream: typeof realityObj.decoy_upstream === 'string' ? realityObj.decoy_upstream : '',
    }
  },

  validate(values, _ctx, setError) {
    let ok = true
    if (values.reality.mode === 'self') {
      if (!values.reality.certId || values.reality.certId <= 0) {
        setError('reality.certId', { message: '请从证书管理中选择一张有效证书' })
        ok = false
      }
      if (values.reality.decoyMode === 'static') {
        const dir = values.reality.decoyStaticDir.trim()
        if (!dir || !dir.startsWith('/')) {
          setError('reality.decoyStaticDir', { message: '静态目录须为以 / 开头的绝对路径' })
          ok = false
        } else if (dir.includes('\\') || dir.split('/').includes('..')) {
          setError('reality.decoyStaticDir', { message: '静态目录不得包含 .. 或反斜杠' })
          ok = false
        }
      } else if (values.reality.decoyMode === 'proxy') {
        const raw = values.reality.decoyUpstream.trim()
        let validUrl = false
        try {
          const u = new URL(raw)
          validUrl = (u.protocol === 'http:' || u.protocol === 'https:') && Boolean(u.host)
        } catch {
          validUrl = false
        }
        if (!validUrl) {
          setError('reality.decoyUpstream', { message: '上游地址须为合法的 http:// 或 https:// URL' })
          ok = false
        }
      }
    } else {
      const dest = values.reality.dest.trim()
      const lastColon = dest.lastIndexOf(':')
      const host = lastColon > 0 ? dest.slice(0, lastColon).trim() : ''
      const dp = lastColon > 0 ? Number(dest.slice(lastColon + 1)) : NaN
      if (!host || !Number.isInteger(dp) || dp < 1 || dp > 65535) {
        setError('reality.dest', { message: '须为有效的 host:port（如 www.microsoft.com:443）' })
        ok = false
      }
    }

    const sniList = values.reality.serverNames
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (sniList.length === 0) {
      setError('reality.serverNames', { message: '至少填写一个允许的 SNI 域名' })
      ok = false
    } else {
      const badSni = sniList.find((s) => s.length > 253 || !DOMAIN_RE.test(s))
      if (badSni) {
        setError('reality.serverNames', { message: `域名格式无效：${badSni}` })
        ok = false
      }
    }

    const rawShortIds = values.reality.shortIds.trim()
    const sidList = rawShortIds ? rawShortIds.split(/[\n,]/).map((s) => s.trim()) : ['']
    if (sidList.length > 8) {
      setError('reality.shortIds', { message: '最多填写 8 个 ShortID' })
      ok = false
    } else {
      const badSid = sidList.find((s) => s.length > 16 || s.length % 2 !== 0 || !HEX_RE.test(s))
      if (badSid !== undefined) {
        setError('reality.shortIds', { message: `ShortID 无效（须为 0–16 位偶数十六进制）：${badSid}` })
        ok = false
      }
    }

    if (!values.reality.privateKey.trim()) {
      setError('reality.privateKey', { message: '请点击「生成密钥对」或填入 X25519 私钥' })
      ok = false
    }

    return ok
  },

  serialize(values) {
    const dest = values.reality.mode === 'self' ? '' : values.reality.dest.trim()
    const sniList = values.reality.serverNames
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    const rawShortIds = values.reality.shortIds.trim()
    const sidList = rawShortIds ? rawShortIds.split(/[\n,]/).map((s) => s.trim()) : ['']

    const out: Record<string, unknown> = {
      dest,
      server_names: sniList,
      short_ids: sidList.map((s) => s.toLowerCase()),
      private_key: values.reality.privateKey.trim(),
    }
    if (values.reality.mode === 'self') {
      const dm = values.reality.decoyMode
      if (dm === 'static') {
        out.decoy_mode = 'static'
        out.decoy_static_dir = values.reality.decoyStaticDir.trim()
      } else if (dm === 'proxy') {
        out.decoy_mode = 'proxy'
        out.decoy_upstream = values.reality.decoyUpstream.trim()
      } else {
        out.decoy_mode = 'default'
      }
    }
    return out
  },

  mapApiError(err, setError) {
    const msg = err.message || 'Reality 配置无效'
    const lower = msg.toLowerCase()
    if (lower.includes('cert_id') || msg.includes('证书')) {
      setError('reality.certId', { message: msg })
      return true
    }
    if (lower.includes('dest')) {
      setError('reality.dest', { message: msg })
      return true
    }
    if (lower.includes('server_name') || msg.includes('域名')) {
      setError('reality.serverNames', { message: msg })
      return true
    }
    if (lower.includes('short_id')) {
      setError('reality.shortIds', { message: msg })
      return true
    }
    if (lower.includes('decoy_static_dir')) {
      setError('reality.decoyStaticDir', { message: msg })
      return true
    }
    if (lower.includes('decoy_upstream')) {
      setError('reality.decoyUpstream', { message: msg })
      return true
    }
    if (lower.includes('decoy_mode')) {
      setError('reality.decoyMode', { message: msg })
      return true
    }
    if (lower.includes('private_key')) {
      setError('reality.privateKey', { message: msg })
      return true
    }
    return false
  },
}

/** 解析嵌套的 wire.SecuritySettings（VLESS / Trojan / VMess） */
export function parseNestedSecurity(inbound: Inbound, target: InboundFormValues, fallback: SecurityId = 'tls') {
  const s = inbound.settings ?? {}
  const sec = s.security && typeof s.security === 'object' ? (s.security as Record<string, unknown>) : null
  const secType = (typeof sec?.type === 'string' ? sec.type : fallback) as SecurityId
  target.security = secType
  if (secType === 'tls') {
    tlsSecurityAdapter.parseFromInbound(inbound, target)
  } else if (secType === 'reality') {
    realitySecurityAdapter.parseFromInbound(inbound, target)
  }
}

export function validateSecurityLayer(
  security: SecurityId | '',
  values: InboundFormValues,
  ctx: SectionContext,
  setError: UseFormSetError<InboundFormValues>,
): boolean {
  if (security === 'tls') return tlsSecurityAdapter.validate(values, ctx, setError)
  if (security === 'reality') return realitySecurityAdapter.validate(values, ctx, setError)
  return true
}

/** 序列化为 wire.SecuritySettings 结构（VLESS / Trojan / VMess） */
export function serializeNestedSecurity(
  security: SecurityId | '',
  values: InboundFormValues,
  ctx: SectionContext,
): Record<string, unknown> {
  if (security === 'tls') {
    const alpnList = values.tls.alpn
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    return {
      type: 'tls',
      ...tlsSecurityAdapter.serialize(values, ctx),
      ...(alpnList.length > 0 ? { alpn: alpnList } : {}),
    }
  }
  if (security === 'reality') {
    return {
      type: 'reality',
      ...(values.reality.mode === 'self' && values.reality.certId
        ? { cert_id: values.reality.certId }
        : {}),
      reality: realitySecurityAdapter.serialize(values, ctx),
    }
  }
  return { type: 'none' }
}

export function mapSecurityApiError(
  security: SecurityId | '',
  err: ApiError,
  setError: UseFormSetError<InboundFormValues>,
): boolean {
  if (security === 'tls') return tlsSecurityAdapter.mapApiError(err, setError)
  if (security === 'reality') return realitySecurityAdapter.mapApiError(err, setError)
  return false
}
