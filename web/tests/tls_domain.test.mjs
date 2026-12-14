import assert from 'node:assert/strict'
import test from 'node:test'
import {
  certCoversDomain,
  hasOnlyWildcardDomains,
  isValidTlsDomain,
  splitCertDomains,
} from '../src/components/inbounds/security/tlsDomain.ts'

test('TLSDOMAIN: RFC 6125 wildcard matching and domain validation', () => {
  assert.equal(isValidTlsDomain('hk.194211.xyz'), true)
  assert.equal(isValidTlsDomain('HK.194211.XYZ.'), true)
  assert.equal(isValidTlsDomain('1.2.3.4'), false)
  assert.equal(isValidTlsDomain('*.194211.xyz'), false)
  assert.equal(isValidTlsDomain('localhost'), false)

  assert.equal(certCoversDomain(['*.194211.xyz'], 'hk.194211.xyz'), true)
  assert.equal(certCoversDomain(['*.194211.xyz'], 'HK.194211.XYZ.'), true)
  assert.equal(certCoversDomain(['*.194211.xyz'], 'a.b.194211.xyz'), false)
  assert.equal(certCoversDomain(['*.194211.xyz'], '194211.xyz'), false)
  assert.equal(certCoversDomain(['*.194211.xyz', '194211.xyz'], '194211.xyz'), true)
  assert.equal(certCoversDomain(['*.com'], 'example.com'), false)

  assert.deepEqual(splitCertDomains(['*.194211.xyz', '194211.xyz']), {
    exact: ['194211.xyz'],
    wildcards: ['*.194211.xyz'],
  })
  assert.equal(hasOnlyWildcardDomains(['*.194211.xyz']), true)
  assert.equal(hasOnlyWildcardDomains(['*.194211.xyz', '194211.xyz']), false)
})
