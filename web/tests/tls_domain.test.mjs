import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  certCoversDomain,
  hasOnlyWildcardDomains,
  isTlsServerNameApiError,
  isValidTlsDomain,
  splitCertDomains,
} from '../src/components/inbounds/security/tlsDomain.ts'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, '../..')

test('TLSDOMAIN: RFC 6125 wildcard matching and domain validation', () => {
  assert.equal(isValidTlsDomain('hk.example.net'), true)
  assert.equal(isValidTlsDomain('HK.EXAMPLE.NET.'), true)
  assert.equal(isValidTlsDomain('1.2.3.4'), false)
  assert.equal(isValidTlsDomain('*.example.net'), false)
  assert.equal(isValidTlsDomain('localhost'), false)

  assert.equal(certCoversDomain(['*.example.net'], 'hk.example.net'), true)
  assert.equal(certCoversDomain(['*.example.net'], 'HK.EXAMPLE.NET.'), true)
  assert.equal(certCoversDomain(['*.example.net'], 'a.b.example.net'), false)
  assert.equal(certCoversDomain(['*.example.net'], 'example.net'), false)
  assert.equal(certCoversDomain(['*.example.net', 'example.net'], 'example.net'), true)
  assert.equal(certCoversDomain(['*.com'], 'example.com'), false)

  assert.deepEqual(splitCertDomains(['*.example.net', 'example.net']), {
    exact: ['example.net'],
    wildcards: ['*.example.net'],
  })
  assert.equal(hasOnlyWildcardDomains(['*.example.net']), true)
  assert.equal(hasOnlyWildcardDomains(['*.example.net', 'example.net']), false)
})

test('TLSDOMAIN: 后端服务器域名报错文案与前端 tls.serverName 字段映射保持一致', () => {
  const storeSrc = fs.readFileSync(
    path.join(REPO_ROOT, 'internal/master/store/tls_domain.go'),
    'utf8',
  )
  const serverSrc = fs.readFileSync(
    path.join(REPO_ROOT, 'internal/master/server/inbound_cert_ref.go'),
    'utf8',
  )
  const adaptersSrc = fs.readFileSync(
    path.join(REPO_ROOT, 'web/src/components/inbounds/security/adapters.ts'),
    'utf8',
  )

  // 从后端源码提取实际的报错字符串字面量，防止前后端文案漂移
  const errInvalidMatch = storeSrc.match(/ErrInvalidTLSDomain\s*=\s*errors\.New\("([^"]+)"\)/)
  assert.ok(errInvalidMatch, 'store/tls_domain.go 应定义 ErrInvalidTLSDomain')

  // 确认后端字符串字面量中不再残留旧词「节点域名」
  assert.doesNotMatch(storeSrc, /"[^"\n]*节点域名[^"\n]*"/)
  assert.doesNotMatch(serverSrc, /"[^"\n]*节点域名[^"\n]*"/)

  const serverMessages = [...serverSrc.matchAll(/"([^"\n]*服务器域名[^"\n]*)"/g)].map((m) => m[1])
  assert.ok(serverMessages.length >= 4, `预期提取至少 4 条后端服务器域名报错，实际 ${serverMessages.length}`)

  for (const rawMsg of [errInvalidMatch[1], ...serverMessages]) {
    const rendered = rawMsg.replaceAll('%q', '"bad.example.net"').replaceAll('%s', 'example.net')
    assert.equal(
      isTlsServerNameApiError(rendered),
      true,
      `后端报错应能被前端映射到 tls.serverName：${rendered}`,
    )
  }

  // 非服务器域名报错不应误命中
  assert.equal(isTlsServerNameApiError('cert_pem 解析失败'), false)
  assert.equal(isTlsServerNameApiError('所选证书不存在'), false)

  // 确认 adapters.ts 使用该判定并写入 tls.serverName
  assert.match(adaptersSrc, /if\s*\(isTlsServerNameApiError\(msg\)\)\s*\{\s*setError\('tls\.serverName'/)
})
