import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import fs from 'node:fs'
import {checkDns} from './engines/dnscheck.mjs'

const synStripe = 'sk_live_' + '9876543210abcdef1234'
const synJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig_synthetic_12345'
const rsa2048B64 = 'A'.repeat(392)
const rsa512B64 = 'B'.repeat(128)
const ed25519B64 = 'C'.repeat(44)

const dirtyZone = [
  '\uFEFF; Synthetic dirty BIND zone: api_key=' + synStripe,
  '$ORIGIN SENSITIVE.example.invalid.',
  '$TTL 300',
  '@ IN SOA ns1.SENSITIVE.example.invalid. hostmaster.SENSITIVE.example.invalid. (',
  '  2027010201 ; serial',
  '  3600',
  '  600',
  '  604800',
  '  300 )',
  '@ IN NS ns1.SENSITIVE.example.invalid.',
  '@ IN CNAME edge.SENSITIVE.example.invalid.',
  'bad_ip IN A 999.1.2.3',
  'bad_v6 IN AAAA zzzz::1',
  'priv_v4 IN A 10.20.30.40',
  'priv_v6 IN AAAA fd00::1234',
  'www.SENSITIVE.example.invalid IN A 198.51.100.10',
  'ttl_zero 0 IN A 198.51.100.11',
  'ttl_bad badttl IN A 198.51.100.12',
  'dup IN CNAME target.SENSITIVE.example.invalid.',
  'dup IN A 198.51.100.13',
  '*.sub IN MX 10 mail.SENSITIVE.example.invalid.',
  'mailhost IN MX 10 relay.SENSITIVE.example.invalid.',
  '@ IN TXT "v=spf1 include:a.example.invalid include:b.example.invalid include:c.example.invalid include:d.example.invalid include:e.example.invalid include:f.example.invalid include:g.example.invalid include:h.example.invalid include:i.example.invalid include:j.example.invalid include:k.example.invalid ptr +all"',
  '@ IN TXT "v=spf1 ip4:999.0.0.1/99 ~all"',
  '_dmarc IN TXT "v=DMARC1; p=none; pct=50"',
  's1._domainkey IN TXT "v=DKIM1; k=rsa; t=y; p=' + rsa512B64 + '"',
  '@ IN CAA 0 issue "*"',
  'legacy IN HINFO "x86" "Linux"',
  'leak IN TXT "Authorization: Bearer ' + synJwt + '"',
  'httpurl IN TXT "endpoint=http://api.SENSITIVE.example.invalid/hook"',
  'broken IN A'
].join('\r\n')

const res = checkDns({zone: dirtyZone})
assert.ok(res.counts.recordsChecked >= 20)
assert.ok(res.counts.invalid >= 6)
assert.ok(res.counts.emailAuthExposure >= 4)
assert.ok(res.counts.networkExposure >= 4)
assert.equal(res.counts.secretExposed, 2)
assert.ok(res.counts.zoneHygiene >= 4)

const allFlags = res.events.flatMap(e => e.flags)
for (const expected of [
  'invalid_syntax',
  'invalid_ttl',
  'invalid_ip',
  'cname_at_apex',
  'cname_conflict',
  'multiple_spf_records',
  'invalid_spf_syntax',
  'missing_spf',
  'weak_spf_policy',
  'spf_lookup_limit_exceeded',
  'weak_dmarc_policy',
  'weak_dkim_key',
  'internal_ip_exposed',
  'permissive_caa',
  'wildcard_mx_or_ns',
  'secret_exposed',
  'single_ns_record',
  'zero_or_excessive_ttl',
  'insecure_txt_http_url',
  'deprecated_record_type',
  'missing_trailing_dot'
]) {
  assert.ok(allFlags.includes(expected), `Missing flag: ${expected}`)
}

// Errors must come before warnings
assert.equal(res.events[0].kind, 'error')

// Missing DMARC + missing CAA check, and invalid DMARC syntax check
const missingAuthZone = [
  '$ORIGIN example.invalid.',
  '@ IN A 198.51.100.20'
].join('\n')
const missingAuthRes = checkDns({zone: missingAuthZone})
const missingAuthFlags = missingAuthRes.events.flatMap(e => e.flags)
assert.ok(missingAuthFlags.includes('missing_dmarc'))
assert.ok(missingAuthFlags.includes('missing_caa'))

const badDmarcRes = checkDns({
  zone: '$ORIGIN example.invalid.\n@ IN A 198.51.100.20\n_dmarc IN TXT "v=DMARC1; p=bogus"\n'
})
assert.ok(badDmarcRes.events.some(e => e.kind === 'error' && e.flags.includes('invalid_dmarc_syntax')))

// Redaction guarantee
const serialized = JSON.stringify(res)
assert.doesNotMatch(
  serialized,
  /SENSITIVE|sk_live_|eyJhbGci|10\.20\.30\.40|198\.51\.100|fd00::1234|example\.invalid|DMARC1|DKIM1|spf1|hostmaster/
)

// Clean hardened BIND zone
const cleanZone = [
  '; Hardened zone export with placeholder secret token=changeme',
  '$ORIGIN clean.example.invalid.',
  '$TTL 300',
  '@ IN SOA ns1.clean.example.invalid. hostmaster.clean.example.invalid. 2027010201 3600 600 604800 300',
  '@ IN NS ns1.clean.example.invalid.',
  '@ IN NS ns2.clean.example.invalid.',
  '@ IN A 198.51.100.10',
  '@ IN AAAA 2001:db8::10',
  '@ IN MX 10 mail.clean.example.invalid.',
  '@ IN TXT "v=spf1 include:_spf.clean.example.invalid " "-all"',
  '@ IN TXT "google-site-verification=AbCdEfGhIjKlMnOpQrStUvWxYz123456"',
  '_dmarc IN TXT "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@clean.example.invalid"',
  's2027._domainkey IN TXT "v=DKIM1; k=rsa; h=sha256; p=' + rsa2048B64 + '"',
  'revoked._domainkey IN TXT "v=DKIM1; p="',
  'ed._domainkey IN TXT "v=DKIM1; k=ed25519; p=' + ed25519B64 + '"',
  '@ IN CAA 0 issue "letsencrypt.org"',
  '@ IN CAA 0 iodef "mailto:security@clean.example.invalid"'
].join('\n')

const cleanRes = checkDns({zone: cleanZone})
assert.equal(cleanRes.counts.invalid, 0)
assert.equal(cleanRes.counts.warnings, 0)
assert.equal(cleanRes.events.length, 0)
assert.equal(cleanRes.counts.emailAuthExposure, 0)
assert.equal(cleanRes.counts.networkExposure, 0)
assert.equal(cleanRes.counts.secretExposed, 0)
assert.equal(cleanRes.counts.zoneHygiene, 0)

// Clean and dirty JSON DNS record exports
const cleanJson = JSON.stringify({
  origin: 'json.example.invalid.',
  ttl: 300,
  records: [
    { name: '@', type: 'NS', content: 'ns1.json.example.invalid.' },
    { name: '@', type: 'NS', content: 'ns2.json.example.invalid.' },
    { name: '@', type: 'A', content: '198.51.100.55' },
    { name: '@', type: 'MX', priority: 10, content: 'mail.json.example.invalid.' },
    { name: '@', type: 'TXT', content: 'v=spf1 -all' },
    { name: '_dmarc', type: 'TXT', content: 'v=DMARC1; p=reject; rua=mailto:dmarc@json.example.invalid' },
    { name: '@', type: 'CAA', content: '0 issue "letsencrypt.org"' }
  ]
}, null, 2)
const cleanJsonRes = checkDns({zone: cleanJson})
assert.equal(cleanJsonRes.counts.recordsChecked, 7)
assert.equal(cleanJsonRes.counts.invalid, 0)
assert.equal(cleanJsonRes.counts.warnings, 0)

const dirtyJson = JSON.stringify([
  { name: '@', type: 'A', content: '192.168.1.10', comment: 'api_key=' + synStripe },
  { name: 'db', type: 'AAAA', content: '::1' }
], null, 2)
const dirtyJsonRes = checkDns({zone: dirtyJson})
assert.equal(dirtyJsonRes.counts.recordsChecked, 2)
assert.equal(dirtyJsonRes.counts.secretExposed, 1)
assert.ok(dirtyJsonRes.counts.networkExposure >= 2)
assert.ok(dirtyJsonRes.events.some(e => e.recordIndex === 2 && e.line > 1 && e.flags.includes('internal_ip_exposed')))

// Truncation test (> 50 events)
const manyRecords = ['$ORIGIN trunc.example.invalid.', '@ IN CAA 0 issue "letsencrypt.org"', '_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:d@trunc.example.invalid"']
for (let i = 0; i < 60; i++) {
  manyRecords.push(`h${i} IN A 10.0.0.${(i % 250) + 1}`)
}
const truncRes = checkDns({zone: manyRecords.join('\n')})
assert.equal(truncRes.truncated, true)
assert.equal(truncRes.events.length, 50)
assert.equal(truncRes.counts.networkExposure, 60)

// Rejection tests
assert.throws(() => checkDns({zone: '; only comments\n; second line\n'}))
assert.throws(() => checkDns({zone: '   '}))
assert.throws(() => checkDns({zone: '[]'}))
assert.throws(() => checkDns({zone: '{"records":[]}'}))
assert.throws(() => checkDns({zone: '@ IN A 198.51.100.1\0'}))
assert.throws(() => checkDns({zone: 'x'.repeat(524289)}))
assert.throws(() => checkDns({zone: '@ IN A 198.51.100.1\n' + '\n'.repeat(20001)}))
assert.throws(() => checkDns({zone: 'h IN A 198.51.100.1\n'.repeat(5001)}))

// CLI test with examples/dnscheck.json
const exampleRaw = fs.readFileSync(new URL('./examples/dnscheck.json', import.meta.url), 'utf8')
const cliRun = spawnSync(process.execPath, ['cli.mjs', 'dnscheck'], {
  input: exampleRaw,
  encoding: 'utf8'
})
assert.equal(cliRun.status, 0, cliRun.stderr)
const cliOut = JSON.parse(cliRun.stdout)
assert.equal(cliOut.counts.recordsChecked, 8)
assert.equal(cliOut.counts.invalid, 0)
assert.equal(cliOut.counts.emailAuthExposure, 2)
assert.equal(cliOut.counts.networkExposure, 2)
assert.equal(cliOut.counts.secretExposed, 0)

console.log('PASS dnscheck engine, redaction, BIND/JSON parsing, SPF/DMARC/DKIM/CAA/IP checks, truncation, limits and CLI')
