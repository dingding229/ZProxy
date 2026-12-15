import assert from 'node:assert/strict'
import test from 'node:test'
import {
  certCoversDomain,
  hasOnlyWildcardDomains,
  isValidTlsDomain,
  splitCertDomains,
} from '../src/components/inbounds/security/tlsDomain.ts'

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
